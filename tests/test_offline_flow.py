"""Pruebas end-to-end del flujo offline-first CoDi/Pey, seguridad y webhook."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import sqlite3
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from core.cli import app as cli_app
from core.engine.crypto import (
    build_voucher_payload,
    canonical_json,
    generate_keypair,
    public_key_to_hex,
    sign_voucher,
    verify_voucher,
)
from core.engine.ledger import (
    FAILED_RETRY,
    GENESIS_HASH,
    PENDING_SYNC,
    REJECTED_BY_BANK,
    SYNCED,
    Ledger,
    ReplayAttackError,
)
from core.sync.gateway_interface import (
    ProductionConfigError,
    load_production_gateway_module,
)
from core.sync.sandbox_adapter import LocalSandboxPeyGateway
from core.sync.sync_worker import SyncWorker

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_webhook_server_module() -> ModuleType:
    module_path = REPO_ROOT / "cloud-gateway" / "webhook_server.py"
    spec = importlib.util.spec_from_file_location("cloud_gateway_webhook_server", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load webhook_server module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _setup_ledger_and_keys(tmp_path: Path) -> tuple[Ledger, object, object, str, Path, Path]:
    key_dir = tmp_path / "keys"
    db_path = tmp_path / "ledger.db"
    priv, pub = generate_keypair(key_dir)
    pub_hex = public_key_to_hex(pub)
    ledger = Ledger(db_path)
    ledger.initialize()
    return ledger, priv, pub, pub_hex, db_path, key_dir


def test_01_five_consecutive_offline_payments_chain_intact(tmp_path: Path) -> None:
    """5 cobros consecutivos sin internet quedan PENDING_SYNC con firmas válidas y cadena SHA-256 intacta."""
    ledger, priv, pub, pub_hex, _, _ = _setup_ledger_and_keys(tmp_path)

    records = []
    for i in range(5):
        payload = build_voucher_payload(
            amount=100.0 + i * 25.5,
            concept=f"Cobro offline #{i + 1}",
        )
        sig = sign_voucher(payload, priv)
        assert verify_voucher(payload, sig, pub) is True
        rec = ledger.record_transaction(payload, sig, pub_hex)
        records.append(rec)

    assert len(records) == 5
    assert all(r.status == PENDING_SYNC for r in records)
    assert records[0].prev_hash == GENESIS_HASH
    for idx in range(1, len(records)):
        assert records[idx].prev_hash == records[idx - 1].row_hash

    report = ledger.verify_chain_integrity()
    assert report.ok is True
    assert report.total_records == 5
    assert report.verified_records == 5
    assert report.issues == []


def test_02_replay_attack_rejected_on_duplicate_nonce(tmp_path: Path) -> None:
    """Reutilizar un nonce existente lanza ReplayAttackError y no aumenta filas en SQLite."""
    ledger, priv, _pub, pub_hex, _, _ = _setup_ledger_and_keys(tmp_path)

    fixed_nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    payload_1 = build_voucher_payload(amount=150.0, concept="Cobro original", nonce=fixed_nonce)
    sig_1 = sign_voucher(payload_1, priv)
    ledger.record_transaction(payload_1, sig_1, pub_hex)

    # Mismo nonce pero diferente tx_id y monto para asegurar que falla por nonce (anti-replay)
    payload_2 = build_voucher_payload(amount=250.0, concept="Intento replay", nonce=fixed_nonce)
    assert payload_2["tx_id"] != payload_1["tx_id"]
    sig_2 = sign_voucher(payload_2, priv)

    with pytest.raises(ReplayAttackError):
        ledger.record_transaction(payload_2, sig_2, pub_hex)

    assert len(ledger.list_transactions()) == 1


def test_03_tampered_sqlite_payload_detected_by_audit_and_cli(tmp_path: Path) -> None:
    """Modificar payload_json directamente en SQLite rompe la cadena SHA-256 y CLI audit sale != 0."""
    ledger, priv, _pub, pub_hex, db_path, _ = _setup_ledger_and_keys(tmp_path)

    for i in range(3):
        payload = build_voucher_payload(amount=50.0 * (i + 1), concept=f"Venta {i + 1}")
        sig = sign_voucher(payload, priv)
        ledger.record_transaction(payload, sig, pub_hex)

    assert ledger.verify_chain_integrity().ok is True

    # Manipulación maliciosa directa en SQLite sobre el monto de la transacción 2
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT payload_json FROM transactions WHERE seq = 2").fetchone()
        assert row is not None
        tampered = json.loads(row[0])
        tampered["amount"] = 99999.99
        conn.execute(
            "UPDATE transactions SET payload_json = ? WHERE seq = 2",
            (canonical_json(tampered),),
        )
        conn.commit()

    report = ledger.verify_chain_integrity()
    assert report.ok is False
    assert len(report.issues) >= 1

    runner = CliRunner()
    result = runner.invoke(cli_app, ["audit", "--db-path", str(db_path)])
    assert result.exit_code != 0


def test_04_reconnection_fifo_sync_and_idempotency(tmp_path: Path) -> None:
    """Offline -> caída mid-request -> reconexión FIFO estricto con Idempotency-Key y estados finales."""
    ledger, priv, _pub, pub_hex, _, _ = _setup_ledger_and_keys(tmp_path)

    # 5 transacciones offline en orden conocido: 4 normales y 1 con simulate_reject=True
    specs = [
        (100.0, False),
        (200.0, False),
        (300.0, True),
        (400.0, False),
        (500.0, False),
    ]
    recorded = []
    for idx, (amount, reject) in enumerate(specs):
        payload = build_voucher_payload(
            amount=amount,
            concept=f"FIFO #{idx + 1}",
            simulate_reject=reject,
        )
        sig = sign_voucher(payload, priv)
        recorded.append(ledger.record_transaction(payload, sig, pub_hex))

    # 1) Intento de sync sin internet
    offline_gw = LocalSandboxPeyGateway(online=False)
    offline_report = SyncWorker(
        ledger,
        offline_gw,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ).sync_once()
    assert offline_report.gateway_reachable is False
    assert offline_report.processed == 0
    assert all(tx.status == PENDING_SYNC for tx in ledger.list_transactions())

    # 2) Caída a mitad de petición en la primera transacción -> FAILED_RETRY (retry_count == 1) y corte FIFO
    flaky_gw = LocalSandboxPeyGateway(online=True, fail_next_n=1)
    flaky_report = SyncWorker(
        ledger,
        flaky_gw,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ).sync_once()
    assert flaky_report.gateway_reachable is True
    assert flaky_report.failed_retry == 1

    after_drop = ledger.list_transactions()
    assert after_drop[0].status == FAILED_RETRY
    assert after_drop[0].retry_count == 1
    assert all(tx.status == PENDING_SYNC and tx.retry_count == 0 for tx in after_drop[1:])

    # 3) Reanudar sync online: vaciado FIFO estricto con Idempotency-Key == tx_id
    online_gw = LocalSandboxPeyGateway(online=True)
    sync_report = SyncWorker(
        ledger,
        online_gw,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ).sync_once()

    assert sync_report.gateway_reachable is True
    assert sync_report.processed == 5
    assert sync_report.synced == 4
    assert sync_report.rejected == 1
    assert sync_report.failed_retry == 0
    assert [item.tx_id for item in sync_report.items] == [tx.id for tx in recorded]
    assert all(item.idempotency_key == item.tx_id for item in sync_report.items)

    # 4) Reenviar un cobro con la misma Idempotency-Key retorna respuesta cacheada sin duplicar
    first_tx = recorded[0]
    res_first = online_gw.get_payment_status(first_tx.id)
    res_dup = online_gw.create_codi_charge(first_tx.payload, idempotency_key=first_tx.id)
    assert res_dup == res_first
    assert res_dup.gateway_ref == res_first.gateway_ref

    # 5) Estado final en ledger e integridad SHA-256 intacta
    final_txs = ledger.list_transactions()
    synced_count = sum(1 for tx in final_txs if tx.status == SYNCED)
    rejected_count = sum(1 for tx in final_txs if tx.status == REJECTED_BY_BANK)
    assert synced_count == 4
    assert rejected_count == 1
    assert final_txs[2].status == REJECTED_BY_BANK
    assert ledger.verify_chain_integrity().ok is True


def test_05_prod_check_and_production_gateway_fail_safely_without_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """prod-check y ProductionPeyGateway fallan de forma controlada y descriptiva sin credenciales reales."""
    for var in (
        "PEY_API_KEY",
        "PEY_SECRET",
        "CLABE_RECEPTORA",
        "WEBHOOK_SECRET",
        "PEY_API_BASE_URL",
        "WEBHOOK_PUBLIC_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    runner = CliRunner()
    result = runner.invoke(cli_app, ["prod-check"])
    assert result.exit_code != 0
    assert "DEPLOY_CHECKLIST.md" in result.output
    assert "PEY_API_KEY" in result.output
    assert "CLABE_RECEPTORA" in result.output

    prod_mod = load_production_gateway_module()
    with pytest.raises(ProductionConfigError) as exc_info:
        prod_mod.ProductionPeyGateway(env={})

    err = exc_info.value
    assert "DEPLOY_CHECKLIST.md" in str(err)
    assert len(err.missing_items) > 0


def test_06_webhook_server_hmac_validation_and_ledger_update(tmp_path: Path) -> None:
    """POST /webhooks/pey retorna 401 con HMAC inválido y 200 con HMAC válido actualizando a SYNCED."""
    ledger, priv, _pub, pub_hex, db_path, _ = _setup_ledger_and_keys(tmp_path)
    payload = build_voucher_payload(amount=320.0, concept="Cobro webhook")
    sig = sign_voucher(payload, priv)
    tx = ledger.record_transaction(payload, sig, pub_hex)
    assert tx.status == PENDING_SYNC

    secret = "super_secret_webhook_key_prod_2026"
    webhook_mod = _load_webhook_server_module()
    app = webhook_mod.create_webhook_app(db_path=db_path, webhook_secret=secret)
    client = TestClient(app)

    health_resp = client.get("/health")
    assert health_resp.status_code == 200

    event_body = json.dumps(
        {
            "event": "codi.payment.succeeded",
            "tx_id": tx.id,
            "gateway_ref": "PEY-PROD-998877",
        }
    ).encode("utf-8")

    # Firma inválida -> 401
    bad_resp = client.post(
        "/webhooks/pey",
        content=event_body,
        headers={
            "Content-Type": "application/json",
            "X-Pey-Signature": "sha256=deadbeef",
        },
    )
    assert bad_resp.status_code == 401
    still_pending = ledger.get_transaction(tx.id)
    assert still_pending is not None
    assert still_pending.status == PENDING_SYNC

    # Firma HMAC-SHA256 válida -> 200 y actualización atómica a SYNCED
    valid_sig = hmac.new(secret.encode("utf-8"), event_body, hashlib.sha256).hexdigest()
    ok_resp = client.post(
        "/webhooks/pey",
        content=event_body,
        headers={
            "Content-Type": "application/json",
            "X-Pey-Signature": f"sha256={valid_sig}",
        },
    )
    assert ok_resp.status_code == 200
    body_json = ok_resp.json()
    assert body_json["ok"] is True
    assert body_json["status"] == SYNCED

    updated = ledger.get_transaction(tx.id)
    assert updated is not None
    assert updated.status == SYNCED
    assert updated.gateway_ref == "PEY-PROD-998877"
