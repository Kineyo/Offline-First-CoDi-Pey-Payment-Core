"""Ed25519 voucher signing, verification, and key management for CoDi offline payments."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import math
import os
from pathlib import Path
import secrets
import threading
from typing import Any
import uuid

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_KEY_DIR = Path(".codi_keys")
PRIVATE_KEY_FILENAME = "terminal_ed25519.pem"
PUBLIC_KEY_FILENAME = "terminal_ed25519.pub.pem"
DEFAULT_VOUCHER_TTL_SECONDS = 86400

_KEYPAIR_LOCK = threading.Lock()


class CryptoError(Exception):
    """Base exception for voucher cryptography errors."""


class VoucherSignatureError(CryptoError):
    """Raised when a voucher signature or payload format is invalid."""


class VoucherExpiredError(CryptoError):
    """Raised when a voucher has passed its expiration timestamp."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    return _ensure_utc(datetime.fromisoformat(normalized))


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary deterministically for signing and hashing."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _write_file_atomic(target_path: Path, data: bytes, mode: int) -> None:
    """Write bytes to a sibling temporary file and atomically replace target_path."""
    tmp_path = target_path.parent / f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def generate_keypair(
    key_dir: Path | str = DEFAULT_KEY_DIR,
    overwrite: bool = False,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate and persist an Ed25519 terminal keypair in PEM format."""
    target_dir = Path(key_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    priv_path = target_dir / PRIVATE_KEY_FILENAME
    pub_path = target_dir / PUBLIC_KEY_FILENAME

    if not overwrite and (priv_path.exists() or pub_path.exists()):
        raise FileExistsError(f"Keypair already exists in {target_dir}")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    if not overwrite:
        try:
            fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise FileExistsError(f"Keypair already exists in {target_dir}") from exc

        try:
            with os.fdopen(fd, "wb") as priv_file:
                priv_file.write(private_pem)
            os.chmod(priv_path, 0o600)
            _write_file_atomic(pub_path, public_pem, 0o644)
        except Exception:
            priv_path.unlink(missing_ok=True)
            raise
    else:
        _write_file_atomic(priv_path, private_pem, 0o600)
        _write_file_atomic(pub_path, public_pem, 0o644)

    return private_key, public_key


def load_public_key(key_dir: Path | str = DEFAULT_KEY_DIR) -> Ed25519PublicKey:
    """Load and validate an existing Ed25519 public key from PEM file."""
    target_dir = Path(key_dir)
    pub_path = target_dir / PUBLIC_KEY_FILENAME

    if not pub_path.exists():
        raise FileNotFoundError(f"Public key not found: {pub_path}")

    try:
        public_key = serialization.load_pem_public_key(pub_path.read_bytes())
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError(f"Invalid Ed25519 public key in {pub_path}: {exc}") from exc

    if not isinstance(public_key, Ed25519PublicKey):
        raise CryptoError("Loaded public key is not a valid Ed25519 key.")

    return public_key


def load_keypair(
    key_dir: Path | str = DEFAULT_KEY_DIR,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Load an existing Ed25519 terminal keypair from PEM files."""
    target_dir = Path(key_dir)
    priv_path = target_dir / PRIVATE_KEY_FILENAME

    if not priv_path.exists():
        raise FileNotFoundError(f"Private key not found: {priv_path}")

    try:
        private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError(f"Invalid Ed25519 private key in {priv_path}: {exc}") from exc

    if not isinstance(private_key, Ed25519PrivateKey):
        raise CryptoError("Loaded keys are not valid Ed25519 keys.")

    public_key = load_public_key(target_dir)

    if public_key_to_hex(private_key.public_key()) != public_key_to_hex(public_key):
        raise CryptoError("Public key does not match private key.")

    return private_key, public_key


def load_or_create_keypair(
    key_dir: Path | str = DEFAULT_KEY_DIR,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Load an existing Ed25519 keypair or create a new one if absent."""
    target_dir = Path(key_dir)
    priv_path = target_dir / PRIVATE_KEY_FILENAME
    pub_path = target_dir / PUBLIC_KEY_FILENAME

    with _KEYPAIR_LOCK:
        if priv_path.exists() and pub_path.exists():
            return load_keypair(target_dir)
        if not priv_path.exists() and not pub_path.exists():
            try:
                return generate_keypair(target_dir, overwrite=False)
            except FileExistsError:
                return load_keypair(target_dir)
        raise CryptoError(
            f"Incomplete keypair state in {target_dir}; remove or regenerate with overwrite."
        )


def public_key_to_hex(public_key: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as raw 32-byte hexadecimal."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def public_key_from_hex(pub_hex: str) -> Ed25519PublicKey:
    """Decode an Ed25519 public key from a raw hexadecimal string."""
    if not isinstance(pub_hex, str):
        raise CryptoError("Public key hex must be a string.")
    try:
        raw = bytes.fromhex(pub_hex.strip())
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise CryptoError(f"Invalid Ed25519 public key hex: {exc}") from exc


def build_voucher_payload(
    amount: float,
    currency: str = "MXN",
    merchant_id: str = "MERCHANT_DEMO_001",
    concept: str = "Cobro CoDi Offline",
    nonce: str | None = None,
    tx_id: str | None = None,
    ttl_seconds: int = DEFAULT_VOUCHER_TTL_SECONDS,
    simulate_reject: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate payment parameters and construct a canonicalizable CoDi voucher payload."""
    if isinstance(amount, bool) or not isinstance(amount, (int, float, Decimal)):
        raise ValueError("amount must be a positive finite number.")
    if isinstance(amount, float) and not math.isfinite(amount):
        raise ValueError("amount must be finite.")

    try:
        dec_amount = Decimal(str(amount))
    except InvalidOperation as exc:
        raise ValueError("amount must be a valid decimal number.") from exc

    if not dec_amount.is_finite() or dec_amount <= 0:
        raise ValueError("amount must be greater than 0.")

    normalized_amount = dec_amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if normalized_amount <= Decimal("0.00"):
        raise ValueError("amount must be greater than 0.00 after rounding.")

    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer.")

    for field_name, field_value in (
        ("currency", currency),
        ("merchant_id", merchant_id),
        ("concept", concept),
    ):
        if not isinstance(field_value, str) or not field_value.strip():
            raise ValueError(f"{field_name} must be a non-empty string.")

    now_utc = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
    expires_utc = now_utc + timedelta(seconds=ttl_seconds)

    resolved_tx_id = tx_id if tx_id is not None else str(uuid.uuid4())
    resolved_nonce = nonce if nonce is not None else secrets.token_urlsafe(16)
    for field_name, field_value in (
        ("tx_id", resolved_tx_id),
        ("nonce", resolved_nonce),
    ):
        if (
            not isinstance(field_value, str)
            or not field_value.strip()
            or field_value != field_value.strip()
        ):
            raise ValueError(
                f"{field_name} must be a non-empty string without leading or trailing whitespace."
            )

    return {
        "tx_id": resolved_tx_id,
        "nonce": resolved_nonce,
        "amount": float(normalized_amount),
        "currency": currency,
        "merchant_id": merchant_id,
        "concept": concept,
        "timestamp": _format_utc(now_utc),
        "expires_at": _format_utc(expires_utc),
        "simulate_reject": bool(simulate_reject),
    }


def sign_voucher(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    """Sign a voucher payload using Ed25519 over its canonical JSON representation."""
    message = canonical_json(payload).encode("utf-8")
    return private_key.sign(message).hex()


def assert_voucher_valid(
    payload: dict[str, Any],
    signature_hex: str,
    public_key: Ed25519PublicKey,
    check_expiry: bool = True,
    now: datetime | None = None,
) -> None:
    """Verify voucher Ed25519 signature and optionally expiration, raising on failure."""
    if not isinstance(payload, dict):
        raise VoucherSignatureError("Voucher payload must be a dictionary.")
    if not isinstance(signature_hex, str) or not signature_hex.strip():
        raise VoucherSignatureError("Signature must be a non-empty hex string.")

    try:
        sig_bytes = bytes.fromhex(signature_hex.strip())
    except ValueError as exc:
        raise VoucherSignatureError(f"Malformed hex signature: {exc}") from exc

    try:
        message = canonical_json(payload).encode("utf-8")
        public_key.verify(sig_bytes, message)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise VoucherSignatureError("Invalid Ed25519 voucher signature.") from exc

    if check_expiry:
        try:
            expires_at = _parse_iso_utc(payload.get("expires_at"))
        except ValueError as exc:
            raise VoucherSignatureError(f"Invalid voucher expires_at timestamp: {exc}") from exc

        now_utc = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
        if now_utc >= expires_at:
            raise VoucherExpiredError(f"Voucher expired at {payload.get('expires_at')}.")


def verify_voucher(
    payload: dict[str, Any],
    signature_hex: str,
    public_key: Ed25519PublicKey,
    check_expiry: bool = True,
    now: datetime | None = None,
) -> bool:
    """Return True if voucher signature (and optionally expiration) is valid."""
    try:
        assert_voucher_valid(
            payload=payload,
            signature_hex=signature_hex,
            public_key=public_key,
            check_expiry=check_expiry,
            now=now,
        )
    except CryptoError:
        return False
    return True
