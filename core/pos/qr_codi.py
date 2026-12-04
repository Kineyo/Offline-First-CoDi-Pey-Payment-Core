"""CoDi/EMVCo-compatible offline QR payload builder, validator, and renderer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
from pathlib import Path
import struct
import tempfile
from typing import Any
import zlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import qrcode
import qrcode.constants

from core.engine.crypto import (
    CryptoError,
    _ensure_utc,
    _format_utc,
    _parse_iso_utc,
    assert_voucher_valid,
    canonical_json,
    public_key_to_hex,
)

DEFAULT_QR_TTL_SECONDS = 300
DEFAULT_QR_EXPORT_PATH = Path(tempfile.gettempdir()) / "last_codi_qr.txt"


class CodiQRError(CryptoError):
    """Raised when a CoDi QR payload is malformed, inconsistent, or has an invalid signature."""


class CodiQRExpiredError(CodiQRError):
    """Raised when a CoDi QR payload has exceeded its TTL expiration timestamp."""


def build_codi_payload(
    voucher: dict[str, Any],
    signature: str,
    public_key_hex: str | None = None,
    ttl_seconds: int = DEFAULT_QR_TTL_SECONDS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a CoDi/EMVCo-compatible offline QR payload bound to a signed voucher."""
    if not isinstance(voucher, dict):
        raise CodiQRError("voucher must be a dictionary.")
    if not isinstance(signature, str) or not signature.strip():
        raise CodiQRError("signature must be a non-empty hex string.")

    for required_field in ("tx_id", "nonce", "merchant_id", "currency", "amount"):
        if required_field not in voucher or voucher[required_field] in (None, ""):
            raise CodiQRError(f"voucher is missing required field '{required_field}'.")

    try:
        dec_amount = Decimal(str(voucher["amount"])).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise CodiQRError(f"Invalid voucher amount: {exc}") from exc

    if not dec_amount.is_finite() or dec_amount <= Decimal("0.00"):
        raise CodiQRError("voucher amount must be positive.")

    now_utc = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
    if "expires_at" in voucher and voucher["expires_at"] is not None:
        try:
            expires_at_dt = _parse_iso_utc(voucher["expires_at"])
        except ValueError as exc:
            raise CodiQRError(f"Invalid voucher expires_at: {exc}") from exc
        if now_utc >= expires_at_dt:
            raise CodiQRExpiredError(f"Voucher expired at {voucher['expires_at']}.")
        expires_at = str(voucher["expires_at"])
    else:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise CodiQRError("ttl_seconds must be a positive integer.")
        expires_at_dt = now_utc + timedelta(seconds=ttl_seconds)
        expires_at = _format_utc(expires_at_dt)

    tx_id = str(voucher["tx_id"])
    merchant_id = str(voucher["merchant_id"])
    currency = str(voucher["currency"])
    amount_float = float(dec_amount)
    if "timestamp" in voucher and voucher["timestamp"] is not None:
        try:
            timestamp_dt = _parse_iso_utc(voucher["timestamp"])
        except ValueError as exc:
            raise CodiQRError(f"Invalid voucher timestamp: {exc}") from exc
        timestamp = str(voucher["timestamp"])
    else:
        timestamp_dt = now_utc
        timestamp = _format_utc(now_utc)

    if timestamp_dt > expires_at_dt:
        raise CodiQRError("timestamp cannot be after expires_at.")

    codi_payload: dict[str, Any] = {
        "standard": "CoDi-EMVCo-Offline-v1",
        "TYP": "20",
        "CRY": currency,
        "AMT": f"{dec_amount:.2f}",
        "DEV": merchant_id,
        "merchant_id": merchant_id,
        "amount": amount_float,
        "currency": currency,
        "tx_id": tx_id,
        "reference": f"CODI-{tx_id[:8].upper()}",
        "concept": str(voucher.get("concept", "Cobro CoDi Offline")),
        "nonce": str(voucher["nonce"]),
        "timestamp": timestamp,
        "expires_at": expires_at,
        "signature": signature,
    }
    if public_key_hex is not None:
        codi_payload["public_key"] = public_key_hex

    return codi_payload


def serialize_codi_payload(codi_payload: dict[str, Any]) -> str:
    """Serialize a CoDi QR payload to canonical JSON."""
    return canonical_json(codi_payload)


def _to_cents(value: Any) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def assert_codi_qr_valid(
    codi_payload: dict[str, Any],
    voucher_payload: dict[str, Any],
    public_key: Ed25519PublicKey,
    now: datetime | None = None,
) -> None:
    """Verify QR-to-voucher field correspondence, Ed25519 signature, and expiration."""
    if not isinstance(codi_payload, dict) or not isinstance(voucher_payload, dict):
        raise CodiQRError("Both codi_payload and voucher_payload must be dictionaries.")

    if codi_payload.get("standard") != "CoDi-EMVCo-Offline-v1":
        raise CodiQRError(
            f"Unsupported CoDi QR standard: {codi_payload.get('standard')!r}."
        )
    if codi_payload.get("TYP") != "20":
        raise CodiQRError(f"Unsupported CoDi QR TYP: {codi_payload.get('TYP')!r}.")

    for field in ("tx_id", "nonce", "merchant_id", "currency", "expires_at", "concept", "timestamp"):
        if field not in codi_payload or field not in voucher_payload:
            raise CodiQRError(f"Missing '{field}' in codi_payload or voucher_payload.")
        if codi_payload[field] != voucher_payload[field]:
            raise CodiQRError(
                f"QR/voucher mismatch on '{field}': "
                f"{codi_payload[field]!r} != {voucher_payload[field]!r}."
            )

    if "CRY" not in codi_payload or codi_payload["CRY"] != voucher_payload["currency"]:
        raise CodiQRError(
            f"QR CRY mismatch with voucher currency: "
            f"{codi_payload.get('CRY')!r} != {voucher_payload['currency']!r}."
        )
    if "DEV" not in codi_payload or codi_payload["DEV"] != voucher_payload["merchant_id"]:
        raise CodiQRError(
            f"QR DEV mismatch with voucher merchant_id: "
            f"{codi_payload.get('DEV')!r} != {voucher_payload['merchant_id']!r}."
        )

    try:
        qr_amount = _to_cents(codi_payload["amount"])
        voucher_amount = _to_cents(voucher_payload["amount"])
    except (InvalidOperation, KeyError, TypeError, ValueError) as exc:
        raise CodiQRError(f"Invalid amount in QR or voucher payload: {exc}") from exc

    if qr_amount != voucher_amount:
        raise CodiQRError(
            f"QR/voucher amount mismatch: {qr_amount} != {voucher_amount}."
        )

    if "AMT" not in codi_payload:
        raise CodiQRError("Missing 'AMT' in codi_payload.")
    try:
        qr_amt_str = _to_cents(codi_payload["AMT"])
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise CodiQRError(f"Invalid AMT field in QR payload: {exc}") from exc
    if qr_amt_str != voucher_amount:
        raise CodiQRError(
            f"QR AMT mismatch with voucher amount: {qr_amt_str} != {voucher_amount}."
        )

    if "public_key" in codi_payload:
        qr_pub = codi_payload["public_key"]
        if not isinstance(qr_pub, str) or qr_pub != public_key_to_hex(public_key):
            raise CodiQRError("QR public_key does not match expected terminal public key.")

    try:
        timestamp_dt = _parse_iso_utc(codi_payload["timestamp"])
    except ValueError as exc:
        raise CodiQRError(f"Invalid timestamp in QR payload: {exc}") from exc

    try:
        expires_at_dt = _parse_iso_utc(codi_payload["expires_at"])
    except ValueError as exc:
        raise CodiQRError(f"Invalid expires_at timestamp in QR payload: {exc}") from exc

    if timestamp_dt > expires_at_dt:
        raise CodiQRError("QR timestamp cannot be after expires_at.")

    signature = codi_payload.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise CodiQRError("QR payload is missing a valid signature.")

    try:
        assert_voucher_valid(
            voucher_payload,
            signature,
            public_key,
            check_expiry=False,
        )
    except CryptoError as exc:
        raise CodiQRError(f"QR Ed25519 signature verification failed: {exc}") from exc

    now_utc = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
    if now_utc >= expires_at_dt:
        raise CodiQRExpiredError(f"CoDi QR expired at {codi_payload['expires_at']}.")


def verify_codi_qr(
    codi_payload: dict[str, Any],
    voucher_payload: dict[str, Any],
    public_key: Ed25519PublicKey,
    now: datetime | None = None,
) -> bool:
    """Return True if the CoDi QR payload matches the voucher, signature, and TTL."""
    try:
        assert_codi_qr_valid(
            codi_payload=codi_payload,
            voucher_payload=voucher_payload,
            public_key=public_key,
            now=now,
        )
    except CryptoError:
        return False
    return True


def _build_qr_matrix(data: str) -> list[list[bool]]:
    if not isinstance(data, str) or not data:
        raise CodiQRError("QR data must be a non-empty string.")
    qr = qrcode.QRCode(
        border=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.get_matrix()


def render_qr_terminal(data: str) -> str:
    """Render a QR code as compact Unicode half-block characters for terminal display."""
    matrix = _build_qr_matrix(data)
    width = len(matrix[0]) if matrix else 0
    lines: list[str] = []

    for row_idx in range(0, len(matrix), 2):
        top_row = matrix[row_idx]
        bot_row = matrix[row_idx + 1] if row_idx + 1 < len(matrix) else [False] * width
        chars: list[str] = []
        for top_dark, bot_dark in zip(top_row, bot_row):
            if top_dark and bot_dark:
                chars.append("█")
            elif top_dark and not bot_dark:
                chars.append("▀")
            elif not top_dark and bot_dark:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))

    return "\n".join(lines)


def _png_chunk(chunk_type: bytes, chunk_data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
    return (
        struct.pack("!I", len(chunk_data))
        + chunk_type
        + chunk_data
        + struct.pack("!I", crc)
    )


def render_qr_png_bytes(data: str, scale: int = 4) -> bytes:
    """Render a QR code to an 8-bit grayscale PNG byte string using stdlib zlib/struct."""
    if isinstance(scale, bool) or not isinstance(scale, int) or scale <= 0:
        raise ValueError("scale must be a positive integer.")

    matrix = _build_qr_matrix(data)
    mod_height = len(matrix)
    mod_width = len(matrix[0])
    img_width = mod_width * scale
    img_height = mod_height * scale

    scanlines = bytearray()
    for row in matrix:
        scaled_row = bytearray()
        for is_dark in row:
            pixel = 0 if is_dark else 255
            scaled_row.extend((pixel,) * scale)
        row_bytes = bytes(scaled_row)
        for _ in range(scale):
            scanlines.append(0)  # PNG filter type 0 (None)
            scanlines.extend(row_bytes)

    ihdr = struct.pack("!IIBBBBB", img_width, img_height, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines), level=9)

    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def export_qr_artifacts(
    qr_text: str,
    codi_payload: dict[str, Any],
    txt_path: Path | str | None = DEFAULT_QR_EXPORT_PATH,
    json_path: Path | str | None = None,
    png_path: Path | str | None = None,
) -> dict[str, str]:
    """Write requested QR artifacts (TXT, JSON, PNG) and return a map of written paths."""
    written: dict[str, str] = {}

    if txt_path is not None:
        target = Path(txt_path)
        if target.is_symlink():
            raise CodiQRError(f"Refusing to write QR artifact to symlink: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(qr_text, encoding="utf-8")
        written["txt"] = str(target)

    if json_path is not None:
        target = Path(json_path)
        if target.is_symlink():
            raise CodiQRError(f"Refusing to write QR artifact to symlink: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(codi_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        written["json"] = str(target)

    if png_path is not None:
        target = Path(png_path)
        if target.is_symlink():
            raise CodiQRError(f"Refusing to write QR artifact to symlink: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(render_qr_png_bytes(serialize_codi_payload(codi_payload)))
        written["png"] = str(target)

    return written
