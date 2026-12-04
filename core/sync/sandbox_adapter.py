"""Local sandbox adapter simulating Pey/Banxico CoDi responses offline."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Mapping

from core.sync.gateway_interface import (
    ChargeResult,
    GatewayError,
    GatewayNetworkError,
    PeyGateway,
)


class LocalSandboxPeyGateway(PeyGateway):
    """Deterministic in-memory simulator of the Pey/Banxico CoDi gateway."""

    name: str = "LOCAL_SANDBOX"

    def __init__(
        self,
        online: bool = True,
        latency_ms: int = 0,
        fail_next_n: int = 0,
        webhook_secret: str = "sandbox_webhook_secret_dev_only",
    ) -> None:
        self._online: bool = bool(online)
        self._latency_ms: int = max(0, int(latency_ms))
        self._fail_next_n: int = max(0, int(fail_next_n))
        self._webhook_secret: str = webhook_secret
        self._idempotency_cache: dict[str, ChargeResult] = {}
        self._tx_store: dict[str, ChargeResult] = {}

    def set_online(self, online: bool) -> None:
        """Toggle simulated connectivity (airplane mode vs online)."""
        self._online = bool(online)

    def is_reachable(self) -> bool:
        """Return whether the sandbox gateway is currently online."""
        return self._online

    def create_codi_charge(
        self,
        voucher: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> ChargeResult:
        """Simulate idempotent CoDi charge creation against Pey/Banxico."""
        if not self._online:
            raise GatewayNetworkError("Sandbox gateway is offline (airplane mode).")

        if self._fail_next_n > 0:
            self._fail_next_n -= 1
            raise GatewayNetworkError("Simulated transient network drop during CoDi charge.")

        if self._latency_ms > 0:
            time.sleep(self._latency_ms / 1000.0)

        tx_id = str(voucher["tx_id"])
        key = idempotency_key or tx_id

        if key in self._idempotency_cache:
            return self._idempotency_cache[key]

        amount = float(voucher.get("amount", 0.0))
        currency = str(voucher.get("currency", "MXN"))
        merchant_id = str(voucher.get("merchant_id", "MERCHANT_DEMO_001"))
        concept = str(voucher.get("concept", "Cobro CoDi Offline"))
        gateway_ref = f"PEY-SBX-{tx_id[:8].upper()}"

        codi_qr_dict = {
            "TYP": "20",
            "DEV": merchant_id,
            "AMT": f"{amount:.2f}",
            "REF": tx_id[:16],
            "MNT": currency,
            "CON": concept[:40],
            "IDEMPOTENCY": key,
        }
        codi_qr_payload = json.dumps(codi_qr_dict, separators=(",", ":"), ensure_ascii=False)

        if voucher.get("simulate_reject"):
            status = "REJECTED_BY_BANK"
            bank_code = "40002"
            reason: str | None = "INSUFFICIENT_FUNDS"
            banxico_msg = "FONDOS_INSUFICIENTES"
        else:
            status = "SYNCED"
            bank_code = "00000"
            reason = None
            banxico_msg = "OPERACION_EXITOSA"

        raw_response: dict[str, Any] = {
            "provider": "pey_sandbox",
            "tx_id": tx_id,
            "gateway_ref": gateway_ref,
            "idempotency_key": key,
            "status": status,
            "banxico_codi": {
                "codigo_operacion": bank_code,
                "mensaje": banxico_msg,
                "referencia": tx_id[:8].upper(),
                "qr_payload": codi_qr_dict,
            },
            "amount": amount,
            "currency": currency,
        }

        result = ChargeResult(
            tx_id=tx_id,
            status=status,
            gateway_ref=gateway_ref,
            codi_qr_payload=codi_qr_payload,
            bank_code=bank_code,
            idempotency_key=key,
            reason=reason,
            raw_response=raw_response,
        )

        self._idempotency_cache[key] = result
        self._tx_store[tx_id] = result
        return result

    def get_payment_status(self, tx_id: str) -> ChargeResult:
        """Retrieve a previously processed transaction from the sandbox store."""
        if not self._online:
            raise GatewayNetworkError("Sandbox gateway is offline (airplane mode).")

        if tx_id not in self._tx_store:
            raise GatewayError(f"Transaction '{tx_id}' not found in sandbox gateway store.")

        return self._tx_store[tx_id]

    def verify_webhook_signature(self, headers: Mapping[str, str], body: bytes) -> bool:
        """Validate `X-Pey-Signature` using HMAC-SHA256 and constant-time comparison."""
        signature: str | None = None
        for header_name, header_val in headers.items():
            if header_name.lower() == "x-pey-signature":
                signature = header_val
                break

        if not signature:
            return False

        provided = signature.strip()
        if provided.lower().startswith("sha256="):
            provided = provided[7:]

        expected = hmac.new(
            self._webhook_secret.encode("utf-8"),
            body,
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(expected, provided.lower())
