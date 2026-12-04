"""Puente HTTP local (FastAPI) para terminales POS e integraciones locales."""

from __future__ import annotations

import inspect
import math
import os
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from core.engine.crypto import (
    DEFAULT_KEY_DIR,
    PUBLIC_KEY_FILENAME,
    CryptoError,
    build_voucher_payload,
    load_or_create_keypair,
    load_public_key,
    public_key_to_hex,
    sign_voucher,
)
from core.engine.ledger import (
    DEFAULT_DB_PATH,
    Ledger,
    LedgerError,
    TransactionRecord,
    VALID_STATUSES,
)
from core.pos.qr_codi import (
    DEFAULT_QR_TTL_SECONDS,
    build_codi_payload,
    render_qr_terminal,
    serialize_codi_payload,
)
from core.sync.gateway_interface import (
    GatewayError,
    GatewayNetworkError,
    PeyGateway,
    ProductionConfigError,
    load_production_gateway_module,
)
from core.sync.sandbox_adapter import LocalSandboxPeyGateway
from core.sync.sync_worker import SyncRunReport, SyncWorker


class ChargeRequest(BaseModel):
    """Petición para crear un cobro CoDi offline-first desde una terminal o frontend POS."""

    amount: float = Field(..., gt=0, le=1_000_000, description="Monto del cobro en MXN (> 0, <= 1,000,000).")
    concept: str = Field(default="Cobro CoDi Offline", min_length=1, max_length=200)
    merchant_id: str | None = Field(default=None)
    ttl_seconds: int = Field(default=DEFAULT_QR_TTL_SECONDS, gt=0, le=86400)
    offline: bool = Field(default=True)
    simulate_reject: bool = Field(default=False)

    @field_validator("amount", "ttl_seconds", mode="before")
    @classmethod
    def _reject_bool_numeric_fields(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("Valores booleanos no están permitidos para amount o ttl_seconds.")
        return value

    @field_validator("amount")
    @classmethod
    def _validate_finite_amount(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0 or value > 1_000_000:
            raise ValueError("amount debe ser un número finito mayor a 0 y <= 1,000,000.")
        return value

    @field_validator("concept")
    @classmethod
    def _validate_concept(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("concept no puede estar vacío o contener solo espacios.")
        if len(stripped) > 200:
            raise ValueError("concept no puede exceder 200 caracteres.")
        return stripped

    @field_validator("merchant_id")
    @classmethod
    def _validate_merchant_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("merchant_id no puede estar vacío.")
        if len(stripped) > 64:
            raise ValueError("merchant_id no puede exceder 64 caracteres.")
        return stripped


class SyncRequest(BaseModel):
    """Petición opcional para especificar el modo del gateway al sincronizar."""

    mode: Literal["sandbox", "prod"] | None = None


def _serialize_transaction(record: TransactionRecord) -> dict[str, Any]:
    payload = record.payload
    return {
        "seq": record.seq,
        "tx_id": record.id,
        "status": record.status,
        "amount": payload.get("amount"),
        "currency": payload.get("currency", "MXN"),
        "merchant_id": payload.get("merchant_id"),
        "concept": payload.get("concept"),
        "nonce": record.nonce,
        "signature": record.signature,
        "row_hash": record.row_hash,
        "prev_hash": record.prev_hash,
        "retry_count": record.retry_count,
        "gateway_ref": record.gateway_ref,
        "last_error": record.last_error,
        "created_at": record.created_at,
        "synced_at": record.synced_at,
        "expires_at": payload.get("expires_at"),
    }


def _sync_report_network_error(report: SyncRunReport) -> str | None:
    """Return an error detail string if a sync run failed due to gateway unreachability or network error."""
    if not report.gateway_reachable:
        return "pasarela no alcanzable"
    if report.failed_retry > 0:
        for item in report.items:
            if item.error:
                return item.error
        return "fallo de red durante la sincronización"
    return None


def _create_fastapi_app(**kwargs: Any) -> FastAPI:
    """Instantiate FastAPI passing `telemetry` only on FastAPI versions that support it."""
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        kwargs.setdefault("telemetry", {"tracing": False, "metrics": False, "logs": False})
    return FastAPI(**kwargs)


def create_pos_app(
    db_path: Path | str | None = None,
    key_dir: Path | str | None = None,
    gateway_mode: str | None = None,
    gateway: PeyGateway | None = None,
) -> FastAPI:
    """Construye la aplicación FastAPI del puente local POS en http://127.0.0.1:8080."""
    app = _create_fastapi_app(
        title="CoDi/Pey Local POS Bridge",
        version="2.0.0",
        description="API HTTP local offline-first para cobros CoDi, QR EMVCo, auditoría SHA-256 y sync FIFO.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _resolve_db_path() -> Path:
        if db_path is not None:
            return Path(db_path)
        return Path(os.environ.get("CODI_DB_PATH", str(DEFAULT_DB_PATH)))

    def _resolve_key_dir() -> Path:
        if key_dir is not None:
            return Path(key_dir)
        return Path(os.environ.get("CODI_KEY_DIR", str(DEFAULT_KEY_DIR)))

    def _resolve_mode_string(override_mode: str | None = None) -> str:
        raw = override_mode if override_mode is not None else (
            gateway_mode if gateway_mode is not None else os.environ.get("PEY_MODE", "sandbox")
        )
        normalized = raw.strip().lower()
        if normalized not in {"sandbox", "prod"}:
            raise HTTPException(
                status_code=400,
                detail=f"Modo de gateway inválido: '{raw}'. Valores soportados: 'sandbox', 'prod'.",
            )
        return normalized

    def _resolve_gateway(override_mode: str | None = None) -> PeyGateway:
        if override_mode is None and gateway is not None:
            return gateway
        mode = _resolve_mode_string(override_mode)
        if mode == "sandbox":
            return LocalSandboxPeyGateway()
        try:
            prod_module = load_production_gateway_module()
            return prod_module.ProductionPeyGateway()
        except (ProductionConfigError, NotImplementedError) as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Gateway productivo no disponible: {exc} "
                    "Consulta cloud-gateway/DEPLOY_CHECKLIST.md y cloud-gateway/production_adapter.py."
                ),
            ) from exc

    @app.post("/api/v1/pos/charge", status_code=201)
    def create_pos_charge(req: ChargeRequest) -> dict[str, Any]:
        resolved_db = _resolve_db_path()
        resolved_keys = _resolve_key_dir()
        resolved_merchant = req.merchant_id or os.environ.get("MERCHANT_ID", "MERCHANT_DEMO_001")

        private_key, public_key = load_or_create_keypair(resolved_keys)
        public_key_hex = public_key_to_hex(public_key)

        ledger = Ledger(resolved_db)
        ledger.initialize()

        try:
            voucher = build_voucher_payload(
                amount=req.amount,
                merchant_id=resolved_merchant,
                concept=req.concept,
                ttl_seconds=req.ttl_seconds,
                simulate_reject=req.simulate_reject,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        signature = sign_voucher(voucher, private_key)
        try:
            record = ledger.record_transaction(voucher, signature, public_key_hex)
        except LedgerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        codi_qr_payload = build_codi_payload(
            voucher,
            signature,
            public_key_hex=public_key_hex,
            ttl_seconds=req.ttl_seconds,
        )
        codi_qr_string = serialize_codi_payload(codi_qr_payload)
        codi_qr_ascii = render_qr_terminal(codi_qr_string)

        if not req.offline:
            resolved_gateway = _resolve_gateway()
            try:
                report = SyncWorker(ledger, resolved_gateway).sync_once()
            except (ProductionConfigError, NotImplementedError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        f"El voucher '{record.id}' quedó guardado en PENDING_SYNC, pero el gateway "
                        f"productivo no está listo: {exc} Revisa cloud-gateway/DEPLOY_CHECKLIST.md."
                    ),
                ) from exc
            except GatewayNetworkError as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"El voucher '{record.id}' quedó guardado en PENDING_SYNC, pero la pasarela no está disponible: {exc}",
                ) from exc
            except GatewayError as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"El voucher '{record.id}' quedó guardado en PENDING_SYNC, pero la pasarela devolvió un error: {exc}",
                ) from exc
            net_err = _sync_report_network_error(report)
            if net_err is not None:
                raise HTTPException(
                    status_code=503,
                    detail=f"El voucher '{record.id}' quedó guardado en PENDING_SYNC, pero la pasarela no está disponible: {net_err}",
                )
            refreshed = ledger.get_transaction(record.id)
            if refreshed is not None:
                record = refreshed

        tx_dict = _serialize_transaction(record)
        return {
            **tx_dict,
            "transaction": tx_dict,
            "codi_qr_payload": codi_qr_payload,
            "codi_qr_string": codi_qr_string,
            "codi_qr_ascii": codi_qr_ascii,
        }

    @app.get("/api/v1/pos/ledger")
    def get_pos_ledger(
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        status: str | None = None,
    ) -> dict[str, Any]:
        if status is not None and status not in VALID_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Estado inválido '{status}'. Valores válidos: {sorted(VALID_STATUSES)}.",
            )

        ledger = Ledger(_resolve_db_path())
        ledger.initialize()
        metrics = ledger.get_metrics()
        records = ledger.list_transactions(status=status)
        total = len(records)
        page = records[offset : offset + limit]

        return {
            "metrics": metrics,
            "pagination": {
                "total": total,
                "limit": limit,
                "offset": offset,
                "returned": len(page),
            },
            "items": [_serialize_transaction(rec) for rec in page],
        }

    @app.post("/api/v1/pos/sync")
    def sync_pos_ledger(body: SyncRequest | None = Body(default=None)) -> dict[str, Any]:
        override_mode = body.mode if body is not None else None
        resolved_gateway = _resolve_gateway(override_mode)

        ledger = Ledger(_resolve_db_path())
        ledger.initialize()

        try:
            report = SyncWorker(ledger, resolved_gateway).sync_once()
        except (ProductionConfigError, NotImplementedError) as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"No se pudo completar la sincronización en modo '{resolved_gateway.name}': {exc} "
                    "Revisa cloud-gateway/DEPLOY_CHECKLIST.md."
                ),
            ) from exc
        except GatewayNetworkError as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"No se pudo completar la sincronización en modo '{resolved_gateway.name}': "
                    f"pasarela no disponible ({exc})."
                ),
            ) from exc
        except GatewayError as exc:
            raise HTTPException(
                status_code=502,
                detail=(
                    f"No se pudo completar la sincronización en modo '{resolved_gateway.name}': "
                    f"error de pasarela ({exc})."
                ),
            ) from exc

        net_err = _sync_report_network_error(report)
        if net_err is not None:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"No se pudo completar la sincronización en modo '{resolved_gateway.name}': "
                    f"pasarela no disponible ({net_err})."
                ),
            )

        return {
            "gateway": resolved_gateway.name,
            "gateway_reachable": report.gateway_reachable,
            "processed": report.processed,
            "synced": report.synced,
            "rejected": report.rejected,
            "failed_retry": report.failed_retry,
            "items": [
                {
                    "tx_id": item.tx_id,
                    "previous_status": item.previous_status,
                    "new_status": item.new_status,
                    "idempotency_key": item.idempotency_key,
                    "gateway_ref": item.gateway_ref,
                    "error": item.error,
                }
                for item in report.items
            ],
        }

    @app.get("/api/v1/pos/audit")
    def audit_pos_ledger() -> dict[str, Any]:
        ledger = Ledger(_resolve_db_path())
        ledger.initialize()
        resolved_keys = _resolve_key_dir()
        expected_pub_hex: str | None = None
        if (resolved_keys / PUBLIC_KEY_FILENAME).is_file():
            try:
                public_key = load_public_key(resolved_keys)
            except (CryptoError, OSError) as exc:
                raise HTTPException(
                    status_code=500,
                    detail=f"Error al cargar llave pública del terminal: {exc}",
                ) from exc
            expected_pub_hex = public_key_to_hex(public_key)
        report = ledger.verify_chain_integrity(expected_public_key_hex=expected_pub_hex)
        return {
            "ok": report.ok,
            "total_records": report.total_records,
            "verified_records": report.verified_records,
            "head_hash": report.head_hash,
            "issues": [
                {
                    "seq": issue.seq,
                    "tx_id": issue.tx_id,
                    "reason": issue.reason,
                }
                for issue in report.issues
            ],
        }

    @app.get("/api/v1/pos/health")
    def pos_health() -> dict[str, Any]:
        resolved_db = _resolve_db_path()
        resolved_keys = _resolve_key_dir()

        if gateway is not None:
            active_mode_name = gateway.name
        else:
            mode = _resolve_mode_string()
            active_mode_name = "LOCAL_SANDBOX" if mode == "sandbox" else "PEY_PRODUCTION"

        checks = load_production_gateway_module().audit_environment()
        missing = [c.key for c in checks if not c.ok]
        passed = sum(1 for c in checks if c.ok)

        return {
            "status": "ok",
            "engine": "ready",
            "active_mode": active_mode_name,
            "ledger_path": str(resolved_db),
            "key_dir": str(resolved_keys),
            "cloud_gateway": {
                "ready": len(missing) == 0,
                "total_checks": len(checks),
                "passed_checks": passed,
                "missing": missing,
                "checks": [
                    {
                        "key": c.key,
                        "ok": c.ok,
                        "detail": c.detail,
                    }
                    for c in checks
                ],
            },
        }

    return app


app = create_pos_app()
