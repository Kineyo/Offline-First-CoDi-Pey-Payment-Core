"""Abstract gateway interface and shared types for Pey/CoDi synchronization."""

from __future__ import annotations

import importlib.util
import sys
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Mapping


class GatewayError(Exception):
    """Base exception for payment gateway errors."""


class GatewayNetworkError(GatewayError):
    """Raised on transient network or connectivity failures with the gateway."""


class ProductionConfigError(GatewayError):
    """Raised when production Pey configuration or credentials are missing or invalid."""

    def __init__(self, message: str, missing_items: list[str] | None = None) -> None:
        self.missing_items: list[str] = list(missing_items) if missing_items else []
        parts = [message.rstrip()]
        if self.missing_items and not any(item in message for item in self.missing_items):
            parts.append(f"Missing or invalid configuration items: {', '.join(self.missing_items)}")

        required_refs = (
            "cloud-gateway/DEPLOY_CHECKLIST.md",
            "cloud-gateway/production_adapter.py",
            "INTEGRATION_CONTRACT.md",
        )
        if not all(ref in message for ref in required_refs):
            parts.append(
                "Action required: review cloud-gateway/DEPLOY_CHECKLIST.md, "
                "configure cloud-gateway/production_adapter.py, and follow INTEGRATION_CONTRACT.md."
            )
        super().__init__("\n".join(parts))


@dataclass(frozen=True)
class ChargeResult:
    """Normalized result returned by any Pey/CoDi gateway adapter."""

    tx_id: str
    status: str
    gateway_ref: str
    codi_qr_payload: str
    bank_code: str
    idempotency_key: str
    reason: str | None = None
    raw_response: dict[str, Any] = field(default_factory=dict)


class PeyGateway(ABC):
    """Abstract contract for local sandbox and cloud production Pey gateways."""

    name: str = "PEY_GATEWAY"

    def is_reachable(self) -> bool:
        """Return whether the gateway is currently reachable."""
        return True

    @abstractmethod
    def create_codi_charge(
        self,
        voucher: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> ChargeResult:
        """Submit an offline-signed voucher to create a CoDi charge idempotently."""

    @abstractmethod
    def get_payment_status(self, tx_id: str) -> ChargeResult:
        """Query the current status of a transaction at the gateway."""

    @abstractmethod
    def verify_webhook_signature(self, headers: Mapping[str, str], body: bytes) -> bool:
        """Verify the HMAC-SHA256 signature of an incoming Pey webhook."""


_MODULE_LOAD_LOCK = threading.Lock()


def load_production_gateway_module(reload: bool = False) -> ModuleType:
    """Dynamically load `<repo_root>/cloud-gateway/production_adapter.py`.

    Uses `importlib.util.spec_from_file_location` because the `cloud-gateway`
    directory contains a hyphen and cannot be imported as a regular Python package.
    Thread-safe and caches the loaded module unless `reload=True`.
    """
    module_name = "cloud_gateway_production_adapter"
    with _MODULE_LOAD_LOCK:
        if not reload and module_name in sys.modules:
            return sys.modules[module_name]

        repo_root = Path(__file__).resolve().parents[2]
        adapter_path = repo_root / "cloud-gateway" / "production_adapter.py"
        if not adapter_path.is_file():
            raise FileNotFoundError(f"Production gateway module not found at {adapter_path}")

        spec = importlib.util.spec_from_file_location(module_name, str(adapter_path))
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not create module spec for {adapter_path}")

        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            sys.modules.pop(module_name, None)
            raise
        return module
