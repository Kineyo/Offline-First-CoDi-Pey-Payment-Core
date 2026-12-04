"""Pruebas de Fase 2: QR CoDi con TTL, POS Bridge API local, chaos y CLI --qr."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from core.cli import app as cli_app
from core.engine.crypto import (
    build_voucher_payload,
    generate_keypair,
    public_key_to_hex,
    sign_voucher,
)
from core.engine.ledger import Ledger
from core.pos.local_api import create_pos_app
from core.pos.qr_codi import (
    CodiQRError,
    CodiQRExpiredError,
    assert_codi_qr_valid,
    build_codi_payload,
    export_qr_artifacts,
    render_qr_terminal,
    serialize_codi_payload,
    verify_codi_qr,
)


def test_01_codi_qr_payload_ttl_rendering_and_tamper_detection(tmp_path: Path) -> None:
    """Genera QR CoDi con firma Ed25519, exporta TXT/JSON/PNG, valida TTL y detecta manipulación."""
    key_dir = tmp_path / "keys"
    priv, pub = generate_keypair(key_dir)
    pub_hex = public_key_to_hex(pub)

    fixed_now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    voucher = build_voucher_payload(
        amount=245.50,
        concept="Café de especialidad",
        ttl_seconds=300,
        now=fixed_now,
    )
    signature = sign_voucher(voucher, priv)

    codi_payload = build_codi_payload(
        voucher,
        signature,
        public_key_hex=pub_hex,
        ttl_seconds=300,
        now=fixed_now,
    )
    serialized = serialize_codi_payload(codi_payload)
    assert isinstance(serialized, str) and len(serialized) > 0

    qr_ascii = render_qr_terminal(serialized)
    assert len(qr_ascii.splitlines()) >= 5
    assert any(ch in qr_ascii for ch in ("█", "▀", "▄"))

    txt_path = tmp_path / "artifacts" / "qr.txt"
    json_path = tmp_path / "artifacts" / "qr.json"
    png_path = tmp_path / "artifacts" / "qr.png"
    exported = export_qr_artifacts(
        qr_ascii,
        codi_payload,
        txt_path=txt_path,
        json_path=json_path,
        png_path=png_path,
    )
    assert Path(exported["txt"]).read_text(encoding="utf-8").strip() != ""
    assert json.loads(Path(exported["json"]).read_text(encoding="utf-8"))["tx_id"] == voucher["tx_id"]
    png_bytes = Path(exported["png"]).read_bytes()
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")

    # Válido dentro del TTL
    assert_codi_qr_valid(codi_payload, voucher, pub, now=fixed_now + timedelta(seconds=120))
    assert verify_codi_qr(codi_payload, voucher, pub, now=fixed_now + timedelta(seconds=120)) is True

    # Expirado fuera del TTL
    expired_now = fixed_now + timedelta(seconds=301)
    with pytest.raises(CodiQRExpiredError):
        assert_codi_qr_valid(codi_payload, voucher, pub, now=expired_now)
    assert verify_codi_qr(codi_payload, voucher, pub, now=expired_now) is False

    # Manipulación de monto o firma
    tampered_amount = dict(codi_payload)
    tampered_amount["amount"] = 9999.00
    with pytest.raises(CodiQRError):
        assert_codi_qr_valid(tampered_amount, voucher, pub, now=fixed_now)
    assert verify_codi_qr(tampered_amount, voucher, pub, now=fixed_now) is False

    tampered_sig = dict(codi_payload)
    tampered_sig["signature"] = "00" * 64
    with pytest.raises(CodiQRError):
        assert_codi_qr_valid(tampered_sig, voucher, pub, now=fixed_now)
    assert verify_codi_qr(tampered_sig, voucher, pub, now=fixed_now) is False


def test_02_pos_bridge_local_api_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida todos los endpoints del POS Bridge local con FastAPI TestClient."""
    for var in (
        "PEY_API_KEY",
        "PEY_SECRET",
        "CLABE_RECEPTORA",
        "WEBHOOK_SECRET",
        "PEY_API_BASE_URL",
        "WEBHOOK_PUBLIC_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    db_path = tmp_path / "pos_ledger.db"
    key_dir = tmp_path / "pos_keys"
    app = create_pos_app(db_path=db_path, key_dir=key_dir, gateway_mode="sandbox")
    client = TestClient(app)

    # 1. Health
    health_resp = client.get("/api/v1/pos/health")
    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["active_mode"] == "LOCAL_SANDBOX"
    assert health_data["cloud_gateway"]["ready"] is False

    # 2. Dos cobros offline: 1 normal y 1 con simulate_reject=True
    charge_1 = client.post(
        "/api/v1/pos/charge",
        json={
            "amount": 185.50,
            "concept": "Cafe Especialidad",
            "ttl_seconds": 300,
            "offline": True,
            "simulate_reject": False,
        },
    )
    assert charge_1.status_code == 201
    c1_data = charge_1.json()
    assert c1_data["codi_qr_payload"]["tx_id"]
    assert c1_data["codi_qr_string"]
    assert any(ch in c1_data["codi_qr_ascii"] for ch in ("█", "▀", "▄"))

    charge_2 = client.post(
        "/api/v1/pos/charge",
        json={
            "amount": 95.00,
            "concept": "Recarga Saldo",
            "ttl_seconds": 300,
            "offline": True,
            "simulate_reject": True,
        },
    )
    assert charge_2.status_code == 201

    # 3. Paginación y métricas de ledger
    ledger_page = client.get("/api/v1/pos/ledger?limit=1&offset=0")
    assert ledger_page.status_code == 200
    page_data = ledger_page.json()
    assert page_data["pagination"]["total"] == 2
    assert page_data["pagination"]["returned"] == 1
    assert len(page_data["items"]) == 1
    assert page_data["metrics"]["pending_count"] == 2

    # 4. Auditoría SHA-256 + Ed25519
    audit_resp = client.get("/api/v1/pos/audit")
    assert audit_resp.status_code == 200
    audit_data = audit_resp.json()
    assert audit_data["ok"] is True
    assert audit_data["verified_records"] == 2

    # 5. Sync FIFO y verificación posterior en ledger
    sync_resp = client.post("/api/v1/pos/sync", json={})
    assert sync_resp.status_code == 200
    sync_data = sync_resp.json()
    assert sync_data["processed"] == 2
    assert sync_data["synced"] == 1
    assert sync_data["rejected"] == 1

    after_sync = client.get("/api/v1/pos/ledger")
    assert after_sync.status_code == 200
    after_metrics = after_sync.json()["metrics"]
    assert after_metrics["pending_count"] == 0
    assert after_metrics["synced_count"] == 1
    assert after_metrics["rejected_count"] == 1


def test_03_cli_chaos_convergence_zero_duplicates(tmp_path: Path) -> None:
    """CLI chaos inyecta caídas deterministas y converge sin duplicados manteniendo integridad."""
    db_path = tmp_path / "chaos_ledger.db"
    key_dir = tmp_path / "chaos_keys"

    runner = CliRunner()
    result = runner.invoke(
        cli_app,
        [
            "chaos",
            "--tx-count",
            "10",
            "--drop-rate",
            "0.4",
            "--reject-rate",
            "0.2",
            "--seed",
            "7",
            "--db-path",
            str(db_path),
            "--key-dir",
            str(key_dir),
        ],
    )
    assert result.exit_code == 0, result.output

    ledger = Ledger(db_path)
    ledger.initialize()
    txs = ledger.list_transactions()
    assert len(txs) == 10
    assert len({tx.id for tx in txs}) == 10
    assert len({tx.nonce for tx in txs}) == 10

    metrics = ledger.get_metrics()
    assert metrics["pending_count"] == 0
    assert metrics["failed_retry_count"] == 0
    assert metrics["synced_count"] == 8
    assert metrics["rejected_count"] == 2
    assert ledger.verify_chain_integrity().ok is True


def test_04_cli_pay_with_qr_and_ttl_exports_file(tmp_path: Path) -> None:
    """CLI pay --offline --qr --ttl 300 --qr-out imprime QR y exporta archivo."""
    db_path = tmp_path / "qr_ledger.db"
    key_dir = tmp_path / "qr_keys"
    qr_out = tmp_path / "qr.txt"

    runner = CliRunner()
    result = runner.invoke(
        cli_app,
        [
            "pay",
            "--amount",
            "150.00",
            "--offline",
            "--qr",
            "--ttl",
            "300",
            "--qr-out",
            str(qr_out),
            "--db-path",
            str(db_path),
            "--key-dir",
            str(key_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    assert qr_out.exists()
    qr_file_text = qr_out.read_text(encoding="utf-8")
    assert qr_file_text.strip() != ""
    assert any(ch in qr_file_text for ch in ("█", "▀", "▄"))
    assert any(ch in result.output for ch in ("█", "▀", "▄"))
