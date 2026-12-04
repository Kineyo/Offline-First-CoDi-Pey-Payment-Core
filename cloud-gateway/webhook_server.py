"""Servidor FastAPI receptor de webhooks productivos de Pey (CoDi / SPEI)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import sys
from typing import Any

from fastapi import FastAPI, HTTPException, Request

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.engine.ledger import Ledger, LedgerError, REJECTED_BY_BANK, SYNCED  # noqa: E402

MAX_WEBHOOK_BODY_BYTES = 65_536
MIN_WEBHOOK_SECRET_LENGTH = 16
_WEBHOOK_PLACEHOLDERS: tuple[str, ...] = (
    "changeme",
    "your_",
    "placeholder",
    "sandbox_",
    "test_",
    "xxx",
)
MAX_FIELD_LENGTH = 256

_EVENT_STATUS_MAP: dict[str, str] = {
    "codi.payment.succeeded": SYNCED,
    "codi.payment.rejected": REJECTED_BY_BANK,
}


def _verify_hmac_signature(secret: str, header_value: str | None, body: bytes) -> bool:
    if not header_value:
        return False

    provided = header_value.strip()
    if provided.lower().startswith("sha256="):
        provided = provided[7:].strip()

    if len(provided) != 64 or not all(c in "0123456789abcdefABCDEF" for c in provided):
        return False

    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided.lower())


def _create_fastapi_app(**kwargs: Any) -> FastAPI:
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        kwargs["telemetry"] = {"tracing": False, "metrics": False, "logs": False}
    return FastAPI(**kwargs)


def create_webhook_app(
    db_path: str | Path | None = None,
    webhook_secret: str | None = None,
) -> FastAPI:
    """Construye la aplicación FastAPI para recibir webhooks autenticados de Pey."""
    app = _create_fastapi_app(
        title="CoDi/Pey Webhook Gateway",
        version="1.0.0",
        description="Receptor HTTPS de notificaciones CoDi/SPEI con verificación HMAC-SHA256.",
    )

    def _resolve_db_path() -> Path:
        if db_path is not None:
            return Path(db_path)
        return Path(os.environ.get("CODI_DB_PATH", "ledger.db"))

    def _resolve_webhook_secret() -> str:
        if webhook_secret is not None:
            return webhook_secret.strip()
        return os.environ.get("WEBHOOK_SECRET", "").strip()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "codi-pey-webhook-gateway"}

    @app.post("/webhooks/pey")
    async def receive_pey_webhook(request: Request) -> dict[str, Any]:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                parsed_length = int(content_length)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail="Cabecera Content-Length inválida.",
                ) from exc
            if parsed_length < 0:
                raise HTTPException(
                    status_code=400,
                    detail="Cabecera Content-Length inválida.",
                )
            if parsed_length > MAX_WEBHOOK_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Cuerpo del webhook excede el límite máximo de {MAX_WEBHOOK_BODY_BYTES} bytes.",
                )

        body = await request.body()
        if len(body) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Cuerpo del webhook excede el límite máximo de {MAX_WEBHOOK_BODY_BYTES} bytes.",
            )

        secret = _resolve_webhook_secret()
        if (
            not secret
            or len(secret) < MIN_WEBHOOK_SECRET_LENGTH
            or any(marker in secret.lower() for marker in _WEBHOOK_PLACEHOLDERS)
        ):
            raise HTTPException(
                status_code=503,
                detail=(
                    "WEBHOOK_SECRET no configurado o inválido (debe tener al menos "
                    f"{MIN_WEBHOOK_SECRET_LENGTH} caracteres y no usar placeholders; "
                    "ver cloud-gateway/DEPLOY_CHECKLIST.md)."
                ),
            )

        signature_header = request.headers.get("X-Pey-Signature")
        if not _verify_hmac_signature(secret, signature_header, body):
            raise HTTPException(
                status_code=401,
                detail="Cabecera X-Pey-Signature ausente o firma HMAC-SHA256 inválida.",
            )

        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Cuerpo JSON del webhook inválido.") from exc

        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="El cuerpo del webhook debe ser un objeto JSON.")

        event = payload.get("event")
        tx_id = payload.get("tx_id")
        gateway_ref = payload.get("gateway_ref")
        reason = payload.get("reason")

        if not isinstance(event, str) or not event.strip():
            raise HTTPException(status_code=400, detail="El campo 'event' es obligatorio.")
        if not isinstance(tx_id, str) or not tx_id.strip():
            raise HTTPException(status_code=400, detail="El campo 'tx_id' es obligatorio.")

        event = event.strip()
        tx_id = tx_id.strip()

        if gateway_ref is not None:
            if (
                not isinstance(gateway_ref, str)
                or gateway_ref.strip() == ""
                or len(gateway_ref.strip()) > MAX_FIELD_LENGTH
            ):
                raise HTTPException(
                    status_code=400,
                    detail=f"El campo 'gateway_ref' debe ser un texto no vacío de máximo {MAX_FIELD_LENGTH} caracteres.",
                )

        if reason is not None:
            if not isinstance(reason, str) or len(reason.strip()) > MAX_FIELD_LENGTH:
                raise HTTPException(
                    status_code=400,
                    detail=f"El campo 'reason' debe ser un texto de máximo {MAX_FIELD_LENGTH} caracteres.",
                )

        target_status = _EVENT_STATUS_MAP.get(event)
        if target_status is None:
            raise HTTPException(
                status_code=400,
                detail=f"Evento webhook no soportado: '{event}'.",
            )

        resolved_db_path = _resolve_db_path()
        ledger = Ledger(resolved_db_path)
        ledger.initialize()

        existing = ledger.get_transaction(tx_id)
        if existing is None:
            raise HTTPException(
                status_code=404,
                detail=f"Transacción '{tx_id}' no encontrada en el ledger.",
            )

        synced_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        last_error = (
            reason.strip()
            if target_status == REJECTED_BY_BANK and reason is not None
            else None
        )
        ref_value = gateway_ref.strip() if gateway_ref is not None else None

        try:
            updated = ledger.update_status(
                tx_id,
                target_status,
                gateway_ref=ref_value,
                last_error=last_error,
                synced_at=synced_at,
            )
        except LedgerError as exc:
            if "not found" in str(exc).lower():
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        return {
            "ok": True,
            "tx_id": updated.id,
            "status": updated.status,
        }

    return app


app = create_webhook_app()
