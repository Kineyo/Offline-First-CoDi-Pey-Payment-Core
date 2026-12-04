"""Adaptador de producción para Pey (CoDi / SPEI) y validador estricto de entorno.

Este módulo vive fuera de ``/core`` y es propiedad del despliegue productivo
bajo HTTPS/TLS y KYC del integrante mayor de edad.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import sys
from typing import Any, Mapping
from urllib.parse import urlparse

import httpx

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.sync.gateway_interface import (  # noqa: E402
    ChargeResult,
    GatewayNetworkError,
    PeyGateway,
    ProductionConfigError,
)

PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "changeme",
    "your_",
    "placeholder",
    "sandbox_",
    "test_",
    "xxx",
    "example.com",
    "example.org",
    "example.net",
    "tu-dominio",
)

_CLABE_WEIGHTS: tuple[int, int, int] = (3, 7, 1)
_DISALLOWED_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


@dataclass(frozen=True)
class EnvCheckResult:
    """Resultado individual de auditoría para una variable de entorno productiva."""

    key: str
    ok: bool
    detail: str


def _contains_placeholder(value: str) -> str | None:
    lowered = value.strip().lower()
    for marker in PLACEHOLDER_MARKERS:
        if marker in lowered:
            return marker
    return None


def validate_clabe(clabe: str) -> tuple[bool, str]:
    """Valida una CLABE interbancaria SPEI de 18 dígitos y su dígito verificador Banxico."""
    if not isinstance(clabe, str):
        return False, "CLABE ausente o con tipo inválido."

    cleaned = clabe.strip()
    if not cleaned:
        return False, "CLABE_RECEPTORA no está configurada."
    if not cleaned.isdigit():
        return False, "CLABE_RECEPTORA debe contener únicamente dígitos numéricos (0-9)."
    if len(cleaned) != 18:
        return False, f"CLABE_RECEPTORA debe tener exactamente 18 dígitos (tiene {len(cleaned)})."
    if len(set(cleaned)) == 1:
        return False, "CLABE_RECEPTORA no puede consistir en un único dígito repetido."

    weighted_sum = 0
    for idx, ch in enumerate(cleaned[:17]):
        weight = _CLABE_WEIGHTS[idx % 3]
        weighted_sum += (int(ch) * weight) % 10

    expected_digit = (10 - (weighted_sum % 10)) % 10
    actual_digit = int(cleaned[17])
    if actual_digit != expected_digit:
        return (
            False,
            f"Dígito verificador SPEI/Banxico inválido (esperado {expected_digit}, recibido {actual_digit}).",
        )

    return True, "CLABE SPEI válida (18 dígitos y dígito verificador Banxico correcto)."


def _check_secret_value(key: str, raw_value: str, min_length: int) -> EnvCheckResult:
    value = raw_value.strip()
    if not value:
        return EnvCheckResult(key=key, ok=False, detail=f"{key} no está configurada o está vacía.")

    marker = _contains_placeholder(value)
    if marker is not None:
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} contiene un placeholder prohibido ('{marker}'). Usa credenciales reales.",
        )

    if len(value) < min_length:
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} es demasiado corta ({len(value)} chars; mínimo requerido: {min_length}).",
        )

    return EnvCheckResult(key=key, ok=True, detail=f"{key} configurada ({len(value)} chars).")


def _check_https_public_url(key: str, raw_value: str) -> EnvCheckResult:
    value = raw_value.strip()
    if not value:
        return EnvCheckResult(key=key, ok=False, detail=f"{key} no está configurada o está vacía.")

    marker = _contains_placeholder(value)
    if marker is not None:
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} contiene un placeholder prohibido ('{marker}').",
        )

    if not value.lower().startswith("https://"):
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} debe comenzar con 'https://' (valor actual: '{value}').",
        )

    parsed = urlparse(value)
    if parsed.username or parsed.password:
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} no debe contener credenciales embebidas en la URL.",
        )

    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc.lower()
    if not hostname:
        return EnvCheckResult(key=key, ok=False, detail=f"{key} no tiene un dominio válido.")

    if (
        hostname in _DISALLOWED_HOSTS
        or "localhost" in netloc
        or "127.0.0.1" in netloc
    ):
        return EnvCheckResult(
            key=key,
            ok=False,
            detail=f"{key} no puede apuntar a localhost ni 127.0.0.1 en producción ('{value}').",
        )

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        if "." not in hostname or hostname.startswith(".") or hostname.endswith("."):
            return EnvCheckResult(
                key=key,
                ok=False,
                detail=f"{key} debe usar un dominio público FQDN válido ('{value}').",
            )
    else:
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return EnvCheckResult(
                key=key,
                ok=False,
                detail=f"{key} no puede apuntar a una dirección IP privada, local o reservada ('{hostname}').",
            )

    return EnvCheckResult(key=key, ok=True, detail=f"{key} válida ({value}).")


def audit_environment(env: Mapping[str, str] | None = None) -> list[EnvCheckResult]:
    """Audita todas las variables requeridas para operar en modo producción con Pey."""
    source: Mapping[str, str] = os.environ if env is None else env

    clabe_raw = source.get("CLABE_RECEPTORA", "")
    clabe_ok, clabe_detail = validate_clabe(clabe_raw)

    return [
        _check_secret_value("PEY_API_KEY", source.get("PEY_API_KEY", ""), min_length=12),
        _check_secret_value("PEY_SECRET", source.get("PEY_SECRET", ""), min_length=16),
        EnvCheckResult(key="CLABE_RECEPTORA", ok=clabe_ok, detail=clabe_detail),
        _check_secret_value("WEBHOOK_SECRET", source.get("WEBHOOK_SECRET", ""), min_length=16),
        _check_https_public_url("PEY_API_BASE_URL", source.get("PEY_API_BASE_URL", "")),
        _check_https_public_url("WEBHOOK_PUBLIC_URL", source.get("WEBHOOK_PUBLIC_URL", "")),
    ]


def validate_environment(env: Mapping[str, str] | None = None) -> None:
    """Valida estrictamente el entorno productivo y lanza ProductionConfigError si algo falla."""
    results = audit_environment(env)
    failed = [item for item in results if not item.ok]
    if not failed:
        return

    missing_items = [f"{item.key}: {item.detail}" for item in failed]
    bullet_list = "\n".join(f"  - {entry}" for entry in missing_items)
    message = (
        "Configuración de producción incompleta o inválida para Pey CoDi/SPEI:\n"
        f"{bullet_list}\n"
        "Revisa cloud-gateway/DEPLOY_CHECKLIST.md, cloud-gateway/production_adapter.py "
        "e INTEGRATION_CONTRACT.md antes de activar el modo productivo."
    )
    raise ProductionConfigError(message, missing_items=missing_items)


class ProductionPeyGateway(PeyGateway):
    """Adaptador productivo de Pey para cobros CoDi/SPEI y verificación HMAC de webhooks."""

    name: str = "PEY_PRODUCTION"

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        source: Mapping[str, str] = os.environ if env is None else env
        validate_environment(source)

        self.base_url: str = source["PEY_API_BASE_URL"].strip().rstrip("/")
        self.api_key: str = source["PEY_API_KEY"].strip()
        self.pey_secret: str = source["PEY_SECRET"].strip()
        self.clabe_receptora: str = source["CLABE_RECEPTORA"].strip()
        self.webhook_secret: str = source["WEBHOOK_SECRET"].strip()
        self.webhook_public_url: str = source["WEBHOOK_PUBLIC_URL"].strip()
        self.timeout_seconds: float = float(timeout_seconds)

    def is_reachable(self) -> bool:
        """Verifica TLS y conectividad ligera hacia la URL base productiva de Pey."""
        if not self.base_url.startswith("https://"):
            return False

        probe_timeout = min(self.timeout_seconds, 3.0)
        try:
            with httpx.Client(timeout=probe_timeout, verify=True) as client:
                response = client.head(self.base_url)
                return response.status_code < 500
        except httpx.HTTPError:
            return False

    def create_codi_charge(
        self,
        voucher: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> ChargeResult:
        """Construye la petición productiva CoDi/SPEI hacia Pey.

        Requiere que el integrante mayor de edad complete el alta KYC y conecte
        la llamada ``httpx.Client(verify=True)`` contra el endpoint productivo oficial.
        """
        tx_id = str(voucher.get("tx_id") or "")
        effective_key = idempotency_key or tx_id

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Idempotency-Key": effective_key,
            "Content-Type": "application/json",
        }
        payload = {
            "tx_id": tx_id,
            "amount": voucher.get("amount"),
            "currency": voucher.get("currency", "MXN"),
            "merchant_id": voucher.get("merchant_id"),
            "concept": voucher.get("concept", "Cobro CoDi Offline"),
            "clabe_receptora": self.clabe_receptora,
            "nonce": voucher.get("nonce"),
            "timestamp": voucher.get("timestamp"),
            "expires_at": voucher.get("expires_at"),
        }

        raise NotImplementedError(
            "Endpoint productivo de creación de cobro CoDi/SPEI aún no conectado. "
            f"Headers preparados ({list(headers.keys())}) y payload con clabe_receptora="
            f"{self.clabe_receptora[:6]}... listos para enviar por "
            f"httpx.Client(verify=True) hacia {self.base_url}/v1/codi/charges "
            "(el integrante mayor de edad debe conectar la llamada real tras completar el alta KYC; "
            "ver cloud-gateway/DEPLOY_CHECKLIST.md y cloud-gateway/production_adapter.py)."
        )

    def get_payment_status(self, tx_id: str) -> ChargeResult:
        """Consulta el estado productivo de una transacción en Pey (pendiente de alta KYC)."""
        if not tx_id:
            raise GatewayNetworkError("tx_id es obligatorio para consultar estado en Pey.")

        raise NotImplementedError(
            f"Endpoint productivo GET de estado para tx_id='{tx_id}' aún no conectado. "
            f"El integrante mayor de edad debe conectar httpx.Client(verify=True).get("
            f"'{self.base_url}/v1/codi/charges/{tx_id}') tras completar el alta KYC en Pey "
            "(ver cloud-gateway/DEPLOY_CHECKLIST.md)."
        )

    def verify_webhook_signature(self, headers: Mapping[str, str], body: bytes) -> bool:
        """Valida HMAC-SHA256 en la cabecera X-Pey-Signature de webhooks entrantes."""
        provided_signature: str | None = None
        for key, value in headers.items():
            if key.lower() == "x-pey-signature":
                provided_signature = value.strip()
                break

        if not provided_signature:
            return False

        if provided_signature.lower().startswith("sha256="):
            provided_signature = provided_signature[7:].strip()

        if not provided_signature:
            return False

        expected_signature = hmac.new(
            self.webhook_secret.encode("utf-8"),
            body,
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(expected_signature, provided_signature.lower())
