"""FIFO store-and-forward synchronization worker for offline CoDi vouchers."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

import httpx

from core.engine.ledger import (
    FAILED_RETRY,
    REJECTED_BY_BANK,
    SYNCED,
    TERMINAL_STATUSES,
    Ledger,
    LedgerError,
)
from core.sync.gateway_interface import (
    GatewayError,
    GatewayNetworkError,
    PeyGateway,
)


@dataclass(frozen=True)
class SyncItemResult:
    """Outcome for a single transaction processed during a sync cycle."""

    tx_id: str
    previous_status: str
    new_status: str
    idempotency_key: str
    gateway_ref: str | None
    error: str | None = None


@dataclass(frozen=True)
class SyncRunReport:
    """Summary of a single `SyncWorker.sync_once()` execution."""

    gateway_reachable: bool
    processed: int
    synced: int
    rejected: int
    failed_retry: int
    items: list[SyncItemResult]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SyncWorker:
    """Drains pending offline transactions to a PeyGateway in strict FIFO order."""

    def __init__(
        self,
        ledger: Ledger,
        gateway: PeyGateway,
        max_retries: int = 5,
        base_backoff_seconds: float = 0.5,
        max_backoff_seconds: float = 30.0,
    ) -> None:
        self.ledger = ledger
        self.gateway = gateway
        self.max_retries = max_retries
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds

    def sync_once(self) -> SyncRunReport:
        """Process pending transactions in strict `seq ASC` FIFO order."""
        with self.ledger.acquire_sync_lock():
            try:
                reachable = self.gateway.is_reachable()
            except (GatewayNetworkError, TimeoutError, ConnectionError, OSError, httpx.HTTPError):
                reachable = False

            if not reachable:
                return SyncRunReport(
                    gateway_reachable=False,
                    processed=0,
                    synced=0,
                    rejected=0,
                    failed_retry=0,
                    items=[],
                )

            pending = self.ledger.get_pending_transactions()
            synced_count = 0
            rejected_count = 0
            failed_retry_count = 0
            items: list[SyncItemResult] = []

            for tx in pending:
                fresh = self.ledger.get_transaction(tx.id)
                if fresh is None or fresh.status in TERMINAL_STATUSES:
                    continue

                if fresh.retry_count >= self.max_retries:
                    items.append(
                        SyncItemResult(
                            tx_id=fresh.id,
                            previous_status=fresh.status,
                            new_status=fresh.status,
                            idempotency_key=fresh.id,
                            gateway_ref=fresh.gateway_ref,
                            error=f"Max retries ({self.max_retries}) exceeded; skipped.",
                        )
                    )
                    continue

                try:
                    result = self.gateway.create_codi_charge(
                        fresh.payload,
                        idempotency_key=fresh.id,
                    )
                except (
                    GatewayNetworkError,
                    TimeoutError,
                    ConnectionError,
                    OSError,
                    httpx.HTTPError,
                ) as exc:
                    try:
                        self.ledger.update_status(
                            fresh.id,
                            FAILED_RETRY,
                            last_error=str(exc),
                            increment_retry=True,
                        )
                    except LedgerError:
                        current = self.ledger.get_transaction(fresh.id)
                        if current is not None and current.status in TERMINAL_STATUSES:
                            continue
                        raise

                    backoff = min(
                        self.max_backoff_seconds,
                        self.base_backoff_seconds * (2 ** fresh.retry_count),
                    )
                    if backoff > 0:
                        time.sleep(backoff)

                    failed_retry_count += 1
                    items.append(
                        SyncItemResult(
                            tx_id=fresh.id,
                            previous_status=fresh.status,
                            new_status=FAILED_RETRY,
                            idempotency_key=fresh.id,
                            gateway_ref=None,
                            error=str(exc),
                        )
                    )
                    # Preserve strict FIFO order: stop draining when the head item hits a network failure.
                    break

                if result.status not in TERMINAL_STATUSES:
                    raise GatewayError(f"Unsupported gateway status returned: {result.status}")

                now_iso = _utc_now_iso()
                last_error_val = result.reason if result.status == REJECTED_BY_BANK else None
                try:
                    self.ledger.update_status(
                        fresh.id,
                        result.status,
                        gateway_ref=result.gateway_ref,
                        last_error=last_error_val,
                        synced_at=now_iso,
                    )
                except LedgerError:
                    current = self.ledger.get_transaction(fresh.id)
                    if current is not None and current.status in TERMINAL_STATUSES:
                        continue
                    raise

                if result.status == SYNCED:
                    synced_count += 1
                else:
                    rejected_count += 1

                items.append(
                    SyncItemResult(
                        tx_id=fresh.id,
                        previous_status=fresh.status,
                        new_status=result.status,
                        idempotency_key=result.idempotency_key,
                        gateway_ref=result.gateway_ref,
                        error=last_error_val,
                    )
                )

            return SyncRunReport(
                gateway_reachable=True,
                processed=len(items),
                synced=synced_count,
                rejected=rejected_count,
                failed_retry=failed_retry_count,
                items=items,
            )

    def run_daemon(
        self,
        interval_seconds: float = 5.0,
        max_cycles: int | None = None,
        on_cycle: Callable[[SyncRunReport], None] | None = None,
    ) -> list[SyncRunReport]:
        """Continuously run `sync_once()` until `max_cycles` is reached or interrupted."""
        reports: list[SyncRunReport] = []
        cycle = 0
        try:
            while max_cycles is None or cycle < max_cycles:
                report = self.sync_once()
                reports.append(report)
                if on_cycle is not None:
                    on_cycle(report)
                cycle += 1
                if max_cycles is not None and cycle >= max_cycles:
                    break
                if interval_seconds > 0:
                    time.sleep(interval_seconds)
        except KeyboardInterrupt:
            pass
        return reports
