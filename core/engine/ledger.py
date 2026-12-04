"""Tamper-evident SQLite WAL ledger with SHA-256 hash chaining and anti-replay protection."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from core.engine.crypto import (
    CryptoError,
    assert_voucher_valid,
    canonical_json,
    public_key_from_hex,
)

GENESIS_HASH = "0" * 64
DEFAULT_DB_PATH = Path("ledger.db")

PENDING_SYNC = "PENDING_SYNC"
FAILED_RETRY = "FAILED_RETRY"
SYNCED = "SYNCED"
REJECTED_BY_BANK = "REJECTED_BY_BANK"
VALID_STATUSES = {PENDING_SYNC, FAILED_RETRY, SYNCED, REJECTED_BY_BANK}
TERMINAL_STATUSES = {SYNCED, REJECTED_BY_BANK}

_SYNC_LOCKS_GUARD = threading.Lock()
_SYNC_LOCKS: dict[str, threading.Lock] = {}


class LedgerError(Exception):
    """Base exception for ledger operations."""


class ReplayAttackError(LedgerError):
    """Raised when a duplicate voucher nonce is submitted to the ledger."""


class ChainIntegrityError(LedgerError):
    """Raised when ledger hash-chain or signature integrity fails."""


@dataclass
class TransactionRecord:
    """Represents a persisted transaction row in the offline ledger."""

    seq: int
    id: str
    nonce: str
    payload_json: str
    signature: str
    public_key: str
    status: str
    prev_hash: str
    row_hash: str
    retry_count: int
    gateway_ref: str | None
    last_error: str | None
    created_at: str
    synced_at: str | None

    @property
    def payload(self) -> dict[str, Any]:
        """Parse and return the stored JSON voucher payload."""
        return json.loads(self.payload_json)


@dataclass
class AuditIssue:
    """Describes a single integrity violation discovered during ledger audit."""

    seq: int | None
    tx_id: str | None
    reason: str


@dataclass
class AuditReport:
    """Summary of a full hash-chain and signature verification pass."""

    ok: bool
    total_records: int
    verified_records: int
    issues: list[AuditIssue]
    head_hash: str


def compute_row_hash(
    prev_hash: str,
    tx_id: str,
    nonce: str,
    payload_json: str,
    signature: str,
    created_at: str,
) -> str:
    """Compute SHA-256 link hash binding a transaction to the previous ledger row."""
    raw = f"{prev_hash}|{tx_id}|{nonce}|{payload_json}|{signature}|{created_at}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _row_to_record(row: sqlite3.Row) -> TransactionRecord:
    return TransactionRecord(
        seq=int(row["seq"]),
        id=str(row["id"]),
        nonce=str(row["nonce"]),
        payload_json=str(row["payload_json"]),
        signature=str(row["signature"]),
        public_key=str(row["public_key"]),
        status=str(row["status"]),
        prev_hash=str(row["prev_hash"]),
        row_hash=str(row["row_hash"]),
        retry_count=int(row["retry_count"]),
        gateway_ref=row["gateway_ref"],
        last_error=row["last_error"],
        created_at=str(row["created_at"]),
        synced_at=row["synced_at"],
    )


class Ledger:
    """Append-only, hash-chained SQLite WAL store for offline CoDi transactions."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def initialize(self) -> None:
        """Enable WAL durability pragmas and create the transactions schema."""
        conn = self._connect()
        try:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            if row is None or str(row[0]).lower() != "wal":
                conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT UNIQUE NOT NULL,
                    nonce TEXT UNIQUE NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    row_hash TEXT NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    gateway_ref TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    synced_at TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);"
            )
        finally:
            conn.close()

    @contextmanager
    def acquire_sync_lock(self) -> Iterator[None]:
        """Serialize ledger sync across threads and local OS processes."""
        is_memory = str(self.db_path) == ":memory:"
        lock_key = ":memory:" if is_memory else str(self.db_path.resolve())
        with _SYNC_LOCKS_GUARD:
            thread_lock = _SYNC_LOCKS.get(lock_key)
            if thread_lock is None:
                thread_lock = threading.Lock()
                _SYNC_LOCKS[lock_key] = thread_lock

        with thread_lock:
            if is_memory or fcntl is None:
                yield
                return

            lock_path = self.db_path.with_name(f"{self.db_path.name}.sync.lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def record_transaction(
        self,
        payload: dict[str, Any],
        signature: str,
        public_key_hex: str,
        created_at: str | None = None,
        verify_sig: bool = True,
    ) -> TransactionRecord:
        """Validate, anti-replay check, hash-chain, and persist a signed voucher."""
        if not isinstance(payload, dict):
            raise LedgerError("Voucher payload must be a dictionary.")

        tx_id = payload.get("tx_id")
        nonce = payload.get("nonce")
        if not isinstance(tx_id, str) or not tx_id.strip() or tx_id != tx_id.strip():
            raise LedgerError(
                "Voucher payload must include a non-empty string 'tx_id' without surrounding whitespace."
            )
        if not isinstance(nonce, str) or not nonce.strip() or nonce != nonce.strip():
            raise LedgerError(
                "Voucher payload must include a non-empty string 'nonce' without surrounding whitespace."
            )

        payload_json = canonical_json(payload)
        if verify_sig:
            public_key = public_key_from_hex(public_key_hex)
            assert_voucher_valid(payload, signature, public_key)

        created_at_val = created_at if created_at is not None else _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing_nonce = conn.execute(
                    "SELECT 1 FROM transactions WHERE nonce = ? LIMIT 1;",
                    (nonce,),
                ).fetchone()
                if existing_nonce is not None:
                    raise ReplayAttackError(
                        f"Replay attack detected: nonce '{nonce}' has already been recorded."
                    )

                existing_id = conn.execute(
                    "SELECT 1 FROM transactions WHERE id = ? LIMIT 1;",
                    (tx_id,),
                ).fetchone()
                if existing_id is not None:
                    raise LedgerError(f"Transaction id '{tx_id}' already exists in ledger.")

                last_row = conn.execute(
                    "SELECT row_hash FROM transactions ORDER BY seq DESC LIMIT 1;"
                ).fetchone()
                prev_hash = str(last_row["row_hash"]) if last_row is not None else GENESIS_HASH
                row_hash = compute_row_hash(
                    prev_hash=prev_hash,
                    tx_id=tx_id,
                    nonce=nonce,
                    payload_json=payload_json,
                    signature=signature,
                    created_at=created_at_val,
                )

                cursor = conn.execute(
                    """
                    INSERT INTO transactions (
                        id, nonce, payload_json, signature, public_key,
                        status, prev_hash, row_hash, retry_count,
                        gateway_ref, last_error, created_at, synced_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, NULL);
                    """,
                    (
                        tx_id,
                        nonce,
                        payload_json,
                        signature,
                        public_key_hex,
                        PENDING_SYNC,
                        prev_hash,
                        row_hash,
                        created_at_val,
                    ),
                )
                inserted_row = conn.execute(
                    "SELECT * FROM transactions WHERE seq = ?;",
                    (cursor.lastrowid,),
                ).fetchone()
                conn.execute("COMMIT;")
            except sqlite3.IntegrityError as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                if "nonce" in str(exc).lower():
                    raise ReplayAttackError(
                        f"Replay attack detected: nonce '{nonce}' already exists."
                    ) from exc
                raise LedgerError(f"Failed to record transaction: {exc}") from exc
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

            if inserted_row is None:
                raise LedgerError("Inserted transaction could not be read back.")
            return _row_to_record(inserted_row)
        finally:
            conn.close()

    def get_transaction(self, tx_id: str) -> TransactionRecord | None:
        """Fetch a single transaction by its UUID, or None if not found."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM transactions WHERE id = ?;",
                (tx_id,),
            ).fetchone()
            return _row_to_record(row) if row is not None else None
        finally:
            conn.close()

    def list_transactions(self, status: str | None = None) -> list[TransactionRecord]:
        """List transactions ordered by ascending sequence number, optionally filtered by status."""
        conn = self._connect()
        try:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM transactions WHERE status = ? ORDER BY seq ASC;",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM transactions ORDER BY seq ASC;"
                ).fetchall()
            return [_row_to_record(row) for row in rows]
        finally:
            conn.close()

    def get_pending_transactions(self) -> list[TransactionRecord]:
        """Return transactions awaiting synchronization in strict FIFO order."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM transactions WHERE status IN (?, ?) ORDER BY seq ASC;",
                (PENDING_SYNC, FAILED_RETRY),
            ).fetchall()
            return [_row_to_record(row) for row in rows]
        finally:
            conn.close()

    def update_status(
        self,
        tx_id: str,
        status: str,
        gateway_ref: str | None = None,
        last_error: str | None = None,
        increment_retry: bool = False,
        synced_at: str | None = None,
    ) -> TransactionRecord:
        """Atomically update mutable synchronization state without altering hashed columns."""
        if status not in VALID_STATUSES:
            raise LedgerError(f"Invalid transaction status: {status}")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                current = conn.execute(
                    "SELECT * FROM transactions WHERE id = ?;",
                    (tx_id,),
                ).fetchone()
                if current is None:
                    raise LedgerError(f"Transaction '{tx_id}' not found.")

                current_status = str(current["status"])
                if current_status in TERMINAL_STATUSES:
                    if status == current_status:
                        conn.execute("ROLLBACK;")
                        return _row_to_record(current)
                    raise LedgerError(
                        f"Cannot transition terminal transaction '{tx_id}' "
                        f"from {current_status} to {status}."
                    )

                new_retry_count = int(current["retry_count"]) + (1 if increment_retry else 0)
                new_gateway_ref = (
                    gateway_ref if gateway_ref is not None else current["gateway_ref"]
                )
                if status == SYNCED and last_error is None:
                    new_last_error = None
                elif last_error is not None:
                    new_last_error = last_error
                else:
                    new_last_error = current["last_error"]

                new_synced_at = synced_at if synced_at is not None else current["synced_at"]

                conn.execute(
                    """
                    UPDATE transactions
                    SET status = ?,
                        retry_count = ?,
                        gateway_ref = ?,
                        last_error = ?,
                        synced_at = ?
                    WHERE id = ?;
                    """,
                    (
                        status,
                        new_retry_count,
                        new_gateway_ref,
                        new_last_error,
                        new_synced_at,
                        tx_id,
                    ),
                )
                updated = conn.execute(
                    "SELECT * FROM transactions WHERE id = ?;",
                    (tx_id,),
                ).fetchone()
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

            if updated is None:
                raise LedgerError(f"Transaction '{tx_id}' vanished during update.")
            return _row_to_record(updated)
        finally:
            conn.close()

    def get_metrics(self) -> dict[str, Any]:
        """Compute transaction counts and MXN amounts grouped by synchronization status."""
        records = self.list_transactions()
        counts = {
            PENDING_SYNC: 0,
            FAILED_RETRY: 0,
            SYNCED: 0,
            REJECTED_BY_BANK: 0,
        }
        amounts = {
            PENDING_SYNC: Decimal("0.00"),
            FAILED_RETRY: Decimal("0.00"),
            SYNCED: Decimal("0.00"),
            REJECTED_BY_BANK: Decimal("0.00"),
        }

        for rec in records:
            if rec.status in counts:
                counts[rec.status] += 1
            try:
                raw_amount = rec.payload.get("amount", 0)
                dec_amount = Decimal(str(raw_amount))
            except (json.JSONDecodeError, InvalidOperation, AttributeError, ValueError):
                dec_amount = Decimal("0.00")
            if rec.status in amounts:
                amounts[rec.status] += dec_amount

        pending_amount = amounts[PENDING_SYNC] + amounts[FAILED_RETRY]
        return {
            "pending_count": counts[PENDING_SYNC],
            "failed_retry_count": counts[FAILED_RETRY],
            "synced_count": counts[SYNCED],
            "rejected_count": counts[REJECTED_BY_BANK],
            "total_count": len(records),
            "pending_amount_mxn": float(pending_amount.quantize(Decimal("0.01"))),
            "synced_amount_mxn": float(amounts[SYNCED].quantize(Decimal("0.01"))),
            "rejected_amount_mxn": float(amounts[REJECTED_BY_BANK].quantize(Decimal("0.01"))),
        }

    def verify_chain_integrity(
        self,
        expected_public_key_hex: str | None = None,
    ) -> AuditReport:
        """Audit every ledger link's prev_hash, SHA-256 row_hash, payload bindings, and Ed25519 signature."""
        records = self.list_transactions()
        issues: list[AuditIssue] = []
        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH
        verified_records = 0

        for rec in records:
            row_ok = True

            if rec.status not in VALID_STATUSES:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=f"Invalid transaction status: {rec.status}",
                    )
                )
                row_ok = False

            if rec.retry_count < 0:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=f"Invalid negative retry_count: {rec.retry_count}",
                    )
                )
                row_ok = False

            if expected_public_key_hex is not None and rec.public_key != expected_public_key_hex:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=(
                            f"public_key mismatch (rogue key): expected "
                            f"{expected_public_key_hex}, got {rec.public_key}"
                        ),
                    )
                )
                row_ok = False

            if rec.prev_hash != expected_prev:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=f"prev_hash mismatch: expected {expected_prev}, got {rec.prev_hash}",
                    )
                )
                row_ok = False

            expected_row_hash = compute_row_hash(
                prev_hash=rec.prev_hash,
                tx_id=rec.id,
                nonce=rec.nonce,
                payload_json=rec.payload_json,
                signature=rec.signature,
                created_at=rec.created_at,
            )
            if rec.row_hash != expected_row_hash:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=(
                            f"row_hash mismatch: expected {expected_row_hash}, got {rec.row_hash}"
                        ),
                    )
                )
                row_ok = False

            try:
                parsed_payload = json.loads(rec.payload_json)
            except json.JSONDecodeError as exc:
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason=f"Invalid payload_json: {exc}",
                    )
                )
                parsed_payload = None
                row_ok = False

            if parsed_payload is not None and not isinstance(parsed_payload, dict):
                issues.append(
                    AuditIssue(
                        seq=rec.seq,
                        tx_id=rec.id,
                        reason="payload_json must decode to a JSON object.",
                    )
                )
                parsed_payload = None
                row_ok = False

            if parsed_payload is not None:
                try:
                    canonical_payload_json = canonical_json(parsed_payload)
                except (TypeError, ValueError) as exc:
                    issues.append(
                        AuditIssue(
                            seq=rec.seq,
                            tx_id=rec.id,
                            reason=f"Non-canonicalizable payload_json: {exc}",
                        )
                    )
                    row_ok = False
                else:
                    if canonical_payload_json != rec.payload_json:
                        issues.append(
                            AuditIssue(
                                seq=rec.seq,
                                tx_id=rec.id,
                                reason="payload_json is not in canonical JSON form.",
                            )
                        )
                        row_ok = False

                if parsed_payload.get("tx_id") != rec.id:
                    issues.append(
                        AuditIssue(
                            seq=rec.seq,
                            tx_id=rec.id,
                            reason=(
                                f"payload tx_id mismatch: expected {rec.id}, "
                                f"got {parsed_payload.get('tx_id')}"
                            ),
                        )
                    )
                    row_ok = False

                if parsed_payload.get("nonce") != rec.nonce:
                    issues.append(
                        AuditIssue(
                            seq=rec.seq,
                            tx_id=rec.id,
                            reason=(
                                f"payload nonce mismatch: expected {rec.nonce}, "
                                f"got {parsed_payload.get('nonce')}"
                            ),
                        )
                    )
                    row_ok = False

                try:
                    pub_key = public_key_from_hex(rec.public_key)
                    assert_voucher_valid(
                        parsed_payload,
                        rec.signature,
                        pub_key,
                        check_expiry=False,
                    )
                except CryptoError as exc:
                    issues.append(
                        AuditIssue(
                            seq=rec.seq,
                            tx_id=rec.id,
                            reason=f"Ed25519 signature verification failed: {exc}",
                        )
                    )
                    row_ok = False

            if row_ok:
                verified_records += 1

            expected_prev = rec.row_hash
            head_hash = rec.row_hash

        return AuditReport(
            ok=len(issues) == 0,
            total_records=len(records),
            verified_records=verified_records,
            issues=issues,
            head_hash=head_hash,
        )
