"""Pruebas Zero-Trust de seguridad, concurrencia, inmutabilidad y contratos."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
from types import ModuleType
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from core.cli import app as cli_app
from core.engine.crypto import (
    PRIVATE_KEY_FILENAME,
    PUBLIC_KEY_FILENAME,
    CryptoError,
    build_voucher_payload,
    canonical_json,
    generate_keypair,
    load_keypair,
    load_or_create_keypair,
    load_public_key,
    public_key_to_hex,
    sign_voucher,
    verify_voucher,
)
from core.engine.ledger import (
    FAILED_RETRY,
    PENDING_SYNC,
    REJECTED_BY_BANK,
    SYNCED,
    Ledger,
    LedgerError,
)
from core.pos.local_api import create_pos_app
from core.pos.qr_codi import (
    CodiQRError,
    CodiQRExpiredError,
    assert_codi_qr_valid,
    build_codi_payload,
    export_qr_artifacts,
)
from core.sync.gateway_interface import (
    ChargeResult,
    GatewayError,
    GatewayNetworkError,
    PeyGateway,
    load_production_gateway_module,
)
from core.sync.sandbox_adapter import LocalSandboxPeyGateway
from core.sync.sync_worker import SyncWorker

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_webhook_server_module() -> ModuleType:
    module_path = REPO_ROOT / "cloud-gateway" / "webhook_server.py"
    spec = importlib.util.spec_from_file_location("cloud_gateway_webhook_server_audit", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load webhook_server module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_01_sqlite_wal_parallel_writes_and_sync_no_locks_or_duplicates(tmp_path: Path) -> None:
    """ThreadPoolExecutor: 12 registros concurrentes + sync paralelo sin database is locked ni duplicados."""
    db_path = tmp_path / "concurrent.db"
    key_dir = tmp_path / "keys"
    priv, pub = generate_keypair(key_dir)
    pub_hex = public_key_to_hex(pub)

    init_ledger = Ledger(db_path)
    init_ledger.initialize()

    vouchers_and_sigs = []
    for idx in range(12):
        payload = build_voucher_payload(amount=10.0 + idx, concept=f"Concurrente #{idx}")
        sig = sign_voucher(payload, priv)
        vouchers_and_sigs.append((payload, sig))

    gw = LocalSandboxPeyGateway(online=True)

    def _record_one(item: tuple[dict, str]) -> str:
        payload, sig = item
        thread_ledger = Ledger(db_path)
        rec = thread_ledger.record_transaction(payload, sig, pub_hex)
        return rec.id

    def _sync_worker_run(_idx: int) -> int:
        thread_ledger = Ledger(db_path)
        report = SyncWorker(
            thread_ledger,
            gw,
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
        ).sync_once()
        return report.processed

    with ThreadPoolExecutor(max_workers=8) as pool:
        write_futures = [pool.submit(_record_one, item) for item in vouchers_and_sigs]
        sync_futures = [pool.submit(_sync_worker_run, i) for i in range(4)]

        recorded_ids = [f.result() for f in write_futures]
        for f in sync_futures:
            f.result()

    # Barrido final para liquidar cualquier registro insertado tras el último sync paralelo
    final_report = SyncWorker(
        init_ledger,
        gw,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ).sync_once()
    assert final_report.gateway_reachable is True

    txs = init_ledger.list_transactions()
    assert len(txs) == 12
    assert len(set(recorded_ids)) == 12
    assert len({tx.id for tx in txs}) == 12
    assert len({tx.nonce for tx in txs}) == 12
    assert all(tx.status == SYNCED for tx in txs)
    assert init_ledger.verify_chain_integrity(expected_public_key_hex=pub_hex).ok is True


def test_02_keypair_permissions_concurrent_init_and_urlsafe_nonce(tmp_path: Path) -> None:
    """Permisos 0o600/0o700, concurrencia en load_or_create_keypair y nonce URL-safe >= 16 chars."""
    key_dir = tmp_path / "secure_keys"
    _priv, pub = generate_keypair(key_dir)
    priv_path = key_dir / PRIVATE_KEY_FILENAME

    assert stat.S_IMODE(os.stat(key_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(priv_path).st_mode) == 0o600
    assert len(public_key_to_hex(pub)) == 64

    concurrent_key_dir = tmp_path / "concurrent_keys"

    def _init_key(_i: int) -> str:
        _, p = load_or_create_keypair(concurrent_key_dir)
        return public_key_to_hex(p)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_init_key, range(8)))

    assert len(set(results)) == 1
    assert stat.S_IMODE(os.stat(concurrent_key_dir / PRIVATE_KEY_FILENAME).st_mode) == 0o600

    nonces = [build_voucher_payload(amount=42.0)["nonce"] for _ in range(10)]
    assert len(set(nonces)) == 10
    for nonce in nonces:
        assert len(nonce) >= 16
        assert re.fullmatch(r"[A-Za-z0-9_-]+", nonce)


def test_03_json_canonicalization_key_order_independent(tmp_path: Path) -> None:
    """verify_voucher valida correctamente tras reconstruir el dict con claves en orden invertido."""
    priv, pub = generate_keypair(tmp_path / "keys")
    payload = build_voucher_payload(amount=333.33, concept="Orden claves")
    sig = sign_voucher(payload, priv)

    reversed_payload = {k: payload[k] for k in reversed(list(payload.keys()))}
    assert list(reversed_payload.keys()) != list(payload.keys())
    assert verify_voucher(reversed_payload, sig, pub) is True


def test_04_rogue_key_injection_detected_by_audit_and_cli(tmp_path: Path) -> None:
    """Una transacción firmada con otra llave Ed25519 falla audit con expected_public_key_hex y CLI."""
    legit_dir = tmp_path / "legit_keys"
    rogue_dir = tmp_path / "rogue_keys"
    db_path = tmp_path / "ledger.db"

    legit_priv, legit_pub = generate_keypair(legit_dir)
    rogue_priv, rogue_pub = generate_keypair(rogue_dir)
    legit_pub_hex = public_key_to_hex(legit_pub)
    rogue_pub_hex = public_key_to_hex(rogue_pub)

    ledger = Ledger(db_path)
    ledger.initialize()

    p1 = build_voucher_payload(amount=100.0, concept="Cobro legítimo")
    ledger.record_transaction(p1, sign_voucher(p1, legit_priv), legit_pub_hex)

    p2 = build_voucher_payload(amount=500.0, concept="Cobro rogue key")
    ledger.record_transaction(p2, sign_voucher(p2, rogue_priv), rogue_pub_hex)

    report = ledger.verify_chain_integrity(expected_public_key_hex=legit_pub_hex)
    assert report.ok is False
    assert len(report.issues) >= 1

    runner = CliRunner()
    cli_res = runner.invoke(
        cli_app,
        ["audit", "--db-path", str(db_path), "--key-dir", str(legit_dir)],
    )
    assert cli_res.exit_code != 0


def test_05_terminal_state_immutability_and_webhook_409_vs_200(tmp_path: Path) -> None:
    """Estados terminales son inmutables en Ledger y webhook devuelve 409/200 según transición."""
    db_path = tmp_path / "ledger.db"
    priv, pub = generate_keypair(tmp_path / "keys")
    pub_hex = public_key_to_hex(pub)

    ledger = Ledger(db_path)
    ledger.initialize()

    p_synced = build_voucher_payload(amount=120.0, concept="Tx Synced")
    tx_synced = ledger.record_transaction(p_synced, sign_voucher(p_synced, priv), pub_hex)
    ledger.update_status(tx_synced.id, SYNCED, gateway_ref="REF-SYNC-1")

    with pytest.raises(LedgerError):
        ledger.update_status(tx_synced.id, REJECTED_BY_BANK, last_error="Intento revertir")

    p_rejected = build_voucher_payload(amount=80.0, concept="Tx Rejected", simulate_reject=True)
    tx_rejected = ledger.record_transaction(p_rejected, sign_voucher(p_rejected, priv), pub_hex)
    ledger.update_status(tx_rejected.id, REJECTED_BY_BANK, gateway_ref="REF-REJ-1", last_error="40002")

    with pytest.raises(LedgerError):
        ledger.update_status(tx_rejected.id, SYNCED, gateway_ref="REF-HIJACK")

    secret = "webhook_zero_trust_secret_2026"
    webhook_mod = _load_webhook_server_module()
    app = webhook_mod.create_webhook_app(db_path=db_path, webhook_secret=secret)
    client = TestClient(app)

    def _signed_post(body_dict: dict) -> object:
        raw = json.dumps(body_dict).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        return client.post(
            "/webhooks/pey",
            content=raw,
            headers={"Content-Type": "application/json", "X-Pey-Signature": f"sha256={sig}"},
        )

    # Transición inválida SYNCED -> REJECTED_BY_BANK devuelve 409 y no muta estado
    conflict_resp = _signed_post(
        {"event": "codi.payment.rejected", "tx_id": tx_synced.id, "reason": "fake_reject"}
    )
    assert conflict_resp.status_code == 409
    assert ledger.get_transaction(tx_synced.id).status == SYNCED

    # Evento idempotente SYNCED -> SYNCED devuelve 200
    idem_resp = _signed_post(
        {"event": "codi.payment.succeeded", "tx_id": tx_synced.id, "gateway_ref": "REF-OTHER"}
    )
    assert idem_resp.status_code == 200
    assert idem_resp.json()["status"] == SYNCED
    assert ledger.get_transaction(tx_synced.id).gateway_ref == "REF-SYNC-1"


def test_06_codi_qr_exact_ttl_boundary_and_cry_dev_tampering(tmp_path: Path) -> None:
    """now == expires_at expira el QR, y alterar CRY/currency/DEV lanza CodiQRError."""
    priv, pub = generate_keypair(tmp_path / "keys")
    pub_hex = public_key_to_hex(pub)
    fixed_now = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)

    voucher = build_voucher_payload(amount=210.0, ttl_seconds=300, now=fixed_now)
    sig = sign_voucher(voucher, priv)
    codi_payload = build_codi_payload(voucher, sig, public_key_hex=pub_hex, ttl_seconds=300, now=fixed_now)

    expires_dt = datetime.fromisoformat(codi_payload["expires_at"].replace("Z", "+00:00"))
    with pytest.raises(CodiQRExpiredError):
        assert_codi_qr_valid(codi_payload, voucher, pub, now=expires_dt)

    bad_cry = dict(codi_payload)
    bad_cry["CRY"] = "USD"
    with pytest.raises(CodiQRError):
        assert_codi_qr_valid(bad_cry, voucher, pub, now=fixed_now)

    bad_currency = dict(codi_payload)
    bad_currency["currency"] = "EUR"
    with pytest.raises(CodiQRError):
        assert_codi_qr_valid(bad_currency, voucher, pub, now=fixed_now)

    bad_dev = dict(codi_payload)
    bad_dev["DEV"] = "MERCHANT_ATTACKER"
    with pytest.raises(CodiQRError):
        assert_codi_qr_valid(bad_dev, voucher, pub, now=fixed_now)


def test_07_production_placeholder_rejection_and_pos_charge_validation(tmp_path: Path) -> None:
    """audit_environment rechaza URLs ejemplo de .env.example y POST /charge valida inputs con 422."""
    prod_mod = load_production_gateway_module()
    checks = prod_mod.audit_environment(
        {
            "PEY_API_KEY": "real_looking_api_key_987654",
            "PEY_SECRET": "real_looking_secret_987654321",
            "CLABE_RECEPTORA": "032180000118359719",
            "WEBHOOK_SECRET": "real_looking_webhook_secret_1234",
            "PEY_API_BASE_URL": "https://api.pey.mx",
            "WEBHOOK_PUBLIC_URL": "https://tu-dominio.example.com/webhooks/pey",
        }
    )
    by_key = {c.key: c for c in checks}
    assert by_key["WEBHOOK_PUBLIC_URL"].ok is False

    app = create_pos_app(
        db_path=tmp_path / "pos.db",
        key_dir=tmp_path / "pos_keys",
        gateway_mode="sandbox",
    )
    client = TestClient(app)

    r_empty_concept = client.post("/api/v1/pos/charge", json={"amount": 100.0, "concept": "   "})
    assert r_empty_concept.status_code == 422

    r_bad_ttl = client.post("/api/v1/pos/charge", json={"amount": 100.0, "ttl_seconds": 90000})
    assert r_bad_ttl.status_code == 422

    r_zero_amount = client.post("/api/v1/pos/charge", json={"amount": 0})
    assert r_zero_amount.status_code == 422


def test_08_cloud_gateway_symlinks_and_readme_isolation() -> None:
    """Verifica symlinks relativos en /cloud-gateway/ y .github/, y aislamiento en README.md."""
    for name in ("CLAUDE.md", ".cursorrules", ".windsurfrules", ".clinerules"):
        link_path = REPO_ROOT / "cloud-gateway" / name
        assert link_path.is_symlink(), f"{link_path} debe ser symlink"
        assert os.readlink(link_path) == "AGENTS.md"
        assert len(link_path.read_text(encoding="utf-8").strip()) > 0

    copilot_path = REPO_ROOT / ".github" / "copilot-instructions.md"
    assert copilot_path.is_symlink()
    assert os.readlink(copilot_path) == "../cloud-gateway/AGENTS.md"
    assert len(copilot_path.read_text(encoding="utf-8").strip()) > 0

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "AGENTS.md" not in readme_text


def test_09_sqlite_pragmas_synchronous_full_and_status_corruption_detection(tmp_path: Path) -> None:
    """Verifica PRAGMA synchronous=FULL/WAL en _connect() y detección de corrupción de estado/retry/JSON."""
    db_path = tmp_path / "pragmas_audit.db"
    priv, pub = generate_keypair(tmp_path / "keys")
    pub_hex = public_key_to_hex(pub)

    ledger = Ledger(db_path)
    ledger.initialize()

    conn = ledger._connect()
    try:
        synchronous_val = conn.execute("PRAGMA synchronous;").fetchone()[0]
        journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
    finally:
        conn.close()

    assert synchronous_val == 2
    assert journal_mode == "wal"

    records = []
    for idx in range(3):
        payload = build_voucher_payload(amount=100.0 + idx, concept=f"Audit #{idx}")
        sig = sign_voucher(payload, priv)
        records.append(ledger.record_transaction(payload, sig, pub_hex))

    ledger.update_status(records[0].id, SYNCED, gateway_ref="REF-OK-1")
    assert ledger.verify_chain_integrity(expected_public_key_hex=pub_hex).ok is True

    def _exec_sql(sql: str, params: tuple[Any, ...]) -> None:
        raw_conn = ledger._connect()
        try:
            raw_conn.execute(sql, params)
        finally:
            raw_conn.close()

    # Corromper status a valor inválido
    _exec_sql("UPDATE transactions SET status = ? WHERE id = ?;", ("HACKED", records[0].id))
    report_bad_status = ledger.verify_chain_integrity(expected_public_key_hex=pub_hex)
    assert report_bad_status.ok is False
    assert any("HACKED" in issue.reason for issue in report_bad_status.issues)
    _exec_sql("UPDATE transactions SET status = ? WHERE id = ?;", (SYNCED, records[0].id))

    # Corromper retry_count a negativo
    _exec_sql("UPDATE transactions SET retry_count = ? WHERE id = ?;", (-1, records[1].id))
    report_bad_retry = ledger.verify_chain_integrity(expected_public_key_hex=pub_hex)
    assert report_bad_retry.ok is False
    assert any("retry_count" in issue.reason for issue in report_bad_retry.issues)
    _exec_sql("UPDATE transactions SET retry_count = ? WHERE id = ?;", (0, records[1].id))

    # Corromper payload_json con formato no canónico
    non_canonical_json = json.dumps(records[2].payload, indent=2, sort_keys=False)
    _exec_sql(
        "UPDATE transactions SET payload_json = ? WHERE id = ?;",
        (non_canonical_json, records[2].id),
    )
    report_bad_json = ledger.verify_chain_integrity(expected_public_key_hex=pub_hex)
    assert report_bad_json.ok is False
    assert any("canonical" in issue.reason.lower() for issue in report_bad_json.issues)


def test_10_fastapi_and_sync_worker_concurrent_no_double_count(tmp_path: Path) -> None:
    """ThreadPoolExecutor con TestClient POST /charge y SyncWorker simultáneos sin doble conteo ni locks."""
    db_path = tmp_path / "pos_concurrent.db"
    key_dir = tmp_path / "keys"
    _, pub = load_or_create_keypair(key_dir)
    pub_hex = public_key_to_hex(pub)

    init_ledger = Ledger(db_path)
    init_ledger.initialize()

    app = create_pos_app(db_path=db_path, key_dir=key_dir, gateway_mode="sandbox")
    gw = LocalSandboxPeyGateway(online=True, latency_ms=10)

    def _post_charge(idx: int) -> str:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/pos/charge",
                json={
                    "amount": 50.0 + idx,
                    "concept": f"Concurrent POS #{idx}",
                    "offline": True,
                },
            )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["tx_id"])

    def _run_sync(_idx: int) -> int:
        worker_ledger = Ledger(db_path)
        report = SyncWorker(
            worker_ledger,
            gw,
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
        ).sync_once()
        return report.synced

    charge_count = 12
    with ThreadPoolExecutor(max_workers=8) as pool:
        charge_futures = [pool.submit(_post_charge, idx) for idx in range(charge_count)]
        sync_futures = [pool.submit(_run_sync, idx) for idx in range(6)]

        created_ids = [f.result() for f in charge_futures]
        parallel_synced = sum(f.result() for f in sync_futures)

    final_report = SyncWorker(
        init_ledger,
        gw,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ).sync_once()
    total_reported_synced = parallel_synced + final_report.synced

    txs = init_ledger.list_transactions()
    actual_synced = sum(1 for tx in txs if tx.status == SYNCED)

    assert len(txs) == charge_count
    assert len(set(created_ids)) == charge_count
    assert len({tx.id for tx in txs}) == charge_count
    assert len({tx.nonce for tx in txs}) == charge_count
    assert actual_synced == charge_count
    assert total_reported_synced == actual_synced
    assert init_ledger.verify_chain_integrity(expected_public_key_hex=pub_hex).ok is True


def test_11_crypto_keypair_mismatch_nan_and_qr_full_tampering(tmp_path: Path) -> None:
    """Valida mismatch de llaves, load_public_key sin privada, NaN, QR expirado, tampering y symlink."""
    dir_a = tmp_path / "keys_a"
    dir_b = tmp_path / "keys_b"
    priv_a, pub_a = generate_keypair(dir_a)
    generate_keypair(dir_b)

    # load_public_key funciona aunque se elimine terminal_ed25519.pem
    dir_pub_only = tmp_path / "keys_pub_only"
    _, pub_only_orig = generate_keypair(dir_pub_only)
    (dir_pub_only / PRIVATE_KEY_FILENAME).unlink()
    loaded_pub = load_public_key(dir_pub_only)
    assert public_key_to_hex(loaded_pub) == public_key_to_hex(pub_only_orig)

    # load_keypair falla si .pub.pem no corresponde a .pem
    shutil.copyfile(dir_b / PUBLIC_KEY_FILENAME, dir_a / PUBLIC_KEY_FILENAME)
    with pytest.raises(CryptoError):
        load_keypair(dir_a)

    # canonical_json rechaza NaN
    with pytest.raises(ValueError):
        canonical_json({"a": float("nan")})

    # build_codi_payload rechaza voucher expirado
    fixed_now = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
    voucher = build_voucher_payload(amount=150.0, concept="QR Tamper", ttl_seconds=300, now=fixed_now)
    sig = sign_voucher(voucher, priv_a)
    pub_hex = public_key_to_hex(pub_a)

    with pytest.raises(CodiQRExpiredError):
        build_codi_payload(
            voucher,
            sig,
            public_key_hex=pub_hex,
            ttl_seconds=300,
            now=fixed_now + timedelta(seconds=301),
        )

    codi_payload = build_codi_payload(
        voucher,
        sig,
        public_key_hex=pub_hex,
        ttl_seconds=300,
        now=fixed_now,
    )
    assert_codi_qr_valid(codi_payload, voucher, pub_a, now=fixed_now)

    # Tampering de campos protegidos y eliminación de CRY/DEV/AMT
    tamper_cases: list[tuple[str, Any]] = [
        ("concept", "Cobro Alterado"),
        ("timestamp", "2026-12-04T14:59:00Z"),
        ("public_key", "0" * 64),
        ("TYP", "99"),
        ("standard", "Fake-QR-v0"),
    ]
    for key, bad_val in tamper_cases:
        mutated = dict(codi_payload)
        mutated[key] = bad_val
        with pytest.raises(CodiQRError):
            assert_codi_qr_valid(mutated, voucher, pub_a, now=fixed_now)

    for required_tag in ("CRY", "DEV", "AMT"):
        mutated = dict(codi_payload)
        mutated.pop(required_tag)
        with pytest.raises(CodiQRError):
            assert_codi_qr_valid(mutated, voucher, pub_a, now=fixed_now)

    # export_qr_artifacts rechaza escribir sobre un symlink
    real_target = tmp_path / "real_target.txt"
    real_target.write_text("KEEP_ME", encoding="utf-8")
    symlink_path = tmp_path / "evil_symlink.txt"
    symlink_path.symlink_to(real_target)

    with pytest.raises(CodiQRError):
        export_qr_artifacts("QR", codi_payload, txt_path=symlink_path)
    assert real_target.read_text(encoding="utf-8") == "KEEP_ME"

    with pytest.raises(CodiQRError):
        export_qr_artifacts("QR", codi_payload, txt_path=None, json_path=symlink_path)
    with pytest.raises(CodiQRError):
        export_qr_artifacts("QR", codi_payload, txt_path=None, png_path=symlink_path)


_VALID_PROD_ENV: dict[str, str] = {
    "PEY_API_KEY": "live_pey_api_key_987654321",
    "PEY_SECRET": "live_pey_secret_key_987654321",
    "CLABE_RECEPTORA": "032180000118359719",
    "WEBHOOK_SECRET": "live_webhook_hmac_secret_987654321",
    "PEY_API_BASE_URL": "https://api.pey.mx",
    "WEBHOOK_PUBLIC_URL": "https://pagos.miempresa.mx/webhooks/pey",
}


@pytest.mark.parametrize("missing_var", list(_VALID_PROD_ENV.keys()))
def test_12_prod_mode_cli_and_prod_check_fail_on_each_missing_var(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    missing_var: str,
) -> None:
    """prod-check y serve --mode prod fallan si falta cualquiera de las 6 variables; valida CLABE/SSRF."""
    monkeypatch.chdir(tmp_path)
    for key, val in _VALID_PROD_ENV.items():
        if key == missing_var:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, val)

    runner = CliRunner()

    prod_check_res = runner.invoke(cli_app, ["prod-check"])
    assert prod_check_res.exit_code != 0
    assert missing_var in prod_check_res.output

    serve_res = runner.invoke(
        cli_app,
        [
            "serve",
            "--mode",
            "prod",
            "--db-path",
            str(tmp_path / "prod_serve.db"),
            "--key-dir",
            str(tmp_path / "prod_keys"),
        ],
    )
    assert serve_res.exit_code != 0
    assert missing_var in serve_res.output

    prod_mod = load_production_gateway_module()

    # Rechazo CLABE de ceros repetidos
    clabe_ok, _ = prod_mod.validate_clabe("0" * 18)
    assert clabe_ok is False
    bad_clabe_env = dict(_VALID_PROD_ENV, CLABE_RECEPTORA="0" * 18)
    assert {c.key: c for c in prod_mod.audit_environment(bad_clabe_env)}["CLABE_RECEPTORA"].ok is False

    # Rechazo SSRF, host sin TLD y URL con credenciales embebidas
    bad_urls = (
        "https://169.254.169.254/hook",
        "https://10.0.0.1/hook",
        "https://192.168.1.1/hook",
        "https://127.0.0.2/hook",
        "https://intranet/hook",
        "https://user:pass@api.pey.mx",
    )
    for bad_url in bad_urls:
        env_with_bad_url = dict(_VALID_PROD_ENV, WEBHOOK_PUBLIC_URL=bad_url)
        checks = {c.key: c for c in prod_mod.audit_environment(env_with_bad_url)}
        assert checks["WEBHOOK_PUBLIC_URL"].ok is False, f"Debió rechazar URL: {bad_url}"


def test_13_webhook_hardening_size_secret_injection_and_types(tmp_path: Path) -> None:
    """Webhook rechaza >64KB (413), secreto débil/placeholder (503), tipos inválidos (400) y resiste inyección."""
    db_path = tmp_path / "webhook.db"
    priv, pub = generate_keypair(tmp_path / "keys")
    pub_hex = public_key_to_hex(pub)

    ledger = Ledger(db_path)
    ledger.initialize()
    payload = build_voucher_payload(amount=250.0, concept="Webhook Hardening")
    tx = ledger.record_transaction(payload, sign_voucher(payload, priv), pub_hex)

    webhook_mod = _load_webhook_server_module()
    valid_secret = "webhook_zero_trust_secret_2026"

    def _post_signed(client: TestClient, body_dict: dict[str, Any], secret: str) -> Any:
        raw = json.dumps(body_dict).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        return client.post(
            "/webhooks/pey",
            content=raw,
            headers={"Content-Type": "application/json", "X-Pey-Signature": f"sha256={sig}"},
        )

    # Body > 64 KB -> 413
    app = webhook_mod.create_webhook_app(db_path=db_path, webhook_secret=valid_secret)
    client = TestClient(app)
    oversized_body = {
        "event": "codi.payment.succeeded",
        "tx_id": tx.id,
        "padding": "A" * 70_000,
    }
    resp_413 = _post_signed(client, oversized_body, valid_secret)
    assert resp_413.status_code == 413

    # Secreto corto o con placeholder -> 503
    for weak_secret in ("short_secret", "changeme_1234567890"):
        weak_app = webhook_mod.create_webhook_app(db_path=db_path, webhook_secret=weak_secret)
        weak_client = TestClient(weak_app)
        resp_503 = _post_signed(
            weak_client,
            {"event": "codi.payment.succeeded", "tx_id": tx.id},
            weak_secret,
        )
        assert resp_503.status_code == 503

    # Evento no permitido -> 400
    resp_bad_event = _post_signed(
        client,
        {"event": "codi.payment.pending", "tx_id": tx.id},
        valid_secret,
    )
    assert resp_bad_event.status_code == 400

    # gateway_ref / reason no-string -> 400
    for bad_val in ({"nested": 1}, 12345, ["list_val"]):
        resp_bad_ref = _post_signed(
            client,
            {"event": "codi.payment.succeeded", "tx_id": tx.id, "gateway_ref": bad_val},
            valid_secret,
        )
        assert resp_bad_ref.status_code == 400

        resp_bad_reason = _post_signed(
            client,
            {"event": "codi.payment.rejected", "tx_id": tx.id, "reason": bad_val},
            valid_secret,
        )
        assert resp_bad_reason.status_code == 400

    # Inyectar "status": "PENDING_SYNC" en codi.payment.succeeded no evita SYNCED ni rompe inmutabilidad
    resp_ok = _post_signed(
        client,
        {
            "event": "codi.payment.succeeded",
            "tx_id": tx.id,
            "status": "PENDING_SYNC",
            "gateway_ref": "REF-WH-OK",
        },
        valid_secret,
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json()["status"] == SYNCED
    persisted = ledger.get_transaction(tx.id)
    assert persisted is not None
    assert persisted.status == SYNCED
    with pytest.raises(LedgerError):
        ledger.update_status(tx.id, REJECTED_BY_BANK, last_error="post_webhook_hijack")


def test_14_sync_worker_httpx_oserror_resilience_and_pos_error_mapping(tmp_path: Path) -> None:
    """SyncWorker maneja httpx.ConnectTimeout/OSError en FIFO; POS mapea errores y rechaza bools."""

    class _ReachabilityFailGateway(PeyGateway):
        name = "REACH_FAIL_GW"

        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def is_reachable(self) -> bool:
            raise self._exc

        def create_codi_charge(
            self, voucher: dict[str, Any], idempotency_key: str | None = None
        ) -> ChargeResult:
            raise AssertionError("No debe llamarse si is_reachable falla")

        def get_payment_status(self, tx_id: str) -> ChargeResult:
            raise AssertionError("No aplica")

        def verify_webhook_signature(self, headers: Any, body: bytes) -> bool:
            return False

    class _ChargeFailGateway(PeyGateway):
        name = "CHARGE_FAIL_GW"

        def __init__(self, exc: Exception) -> None:
            self._exc = exc
            self.calls: list[str] = []

        def is_reachable(self) -> bool:
            return True

        def create_codi_charge(
            self, voucher: dict[str, Any], idempotency_key: str | None = None
        ) -> ChargeResult:
            self.calls.append(str(voucher["tx_id"]))
            raise self._exc

        def get_payment_status(self, tx_id: str) -> ChargeResult:
            raise AssertionError("No aplica")

        def verify_webhook_signature(self, headers: Any, body: bytes) -> bool:
            return False

    db_path = tmp_path / "worker_resilience.db"
    key_dir = tmp_path / "keys"
    priv, pub = generate_keypair(key_dir)
    pub_hex = public_key_to_hex(pub)

    ledger = Ledger(db_path)
    ledger.initialize()
    p1 = build_voucher_payload(amount=110.0, concept="FIFO #1")
    p2 = build_voucher_payload(amount=220.0, concept="FIFO #2")
    tx1 = ledger.record_transaction(p1, sign_voucher(p1, priv), pub_hex)
    tx2 = ledger.record_transaction(p2, sign_voucher(p2, priv), pub_hex)

    # is_reachable() con httpx.ConnectTimeout y OSError
    for exc in (httpx.ConnectTimeout("timeout"), OSError("network unreachable")):
        report = SyncWorker(
            ledger,
            _ReachabilityFailGateway(exc),
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
        ).sync_once()
        assert report.gateway_reachable is False
        assert report.processed == 0

    # create_codi_charge() con httpx.ConnectTimeout y OSError preservando FIFO estricto
    for expected_retry, exc in enumerate(
        (httpx.ConnectTimeout("charge timeout"), OSError("broken pipe")),
        start=1,
    ):
        gw = _ChargeFailGateway(exc)
        report = SyncWorker(
            ledger,
            gw,
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
        ).sync_once()
        assert report.gateway_reachable is True
        assert report.failed_retry == 1
        assert report.processed == 1
        assert gw.calls == [tx1.id]

        t1 = ledger.get_transaction(tx1.id)
        t2 = ledger.get_transaction(tx2.id)
        assert t1 is not None and t1.status == FAILED_RETRY and t1.retry_count == expected_retry
        assert t2 is not None and t2.status == PENDING_SYNC and t2.retry_count == 0

    # Mapeo GatewayNetworkError -> 503 y GatewayError -> 502 en POS /charge y /sync
    for exc, expected_code in (
        (GatewayNetworkError("down"), 503),
        (GatewayError("bad gateway response"), 502),
    ):
        pos_db = tmp_path / f"pos_err_{expected_code}.db"
        pos_keys = tmp_path / f"pos_keys_{expected_code}"
        pos_app = create_pos_app(
            db_path=pos_db,
            key_dir=pos_keys,
            gateway=_ChargeFailGateway(exc),
        )
        pos_client = TestClient(pos_app)

        charge_resp = pos_client.post(
            "/api/v1/pos/charge",
            json={"amount": 75.0, "concept": "Online Error Map", "offline": False},
        )
        assert charge_resp.status_code == expected_code

        sync_resp = pos_client.post("/api/v1/pos/sync")
        assert sync_resp.status_code == expected_code

    # ChargeRequest rechaza booleanos (422) y GET /audit funciona sin .pem privado
    clean_db = tmp_path / "pos_clean.db"
    clean_keys = tmp_path / "pos_clean_keys"
    clean_app = create_pos_app(db_path=clean_db, key_dir=clean_keys, gateway_mode="sandbox")
    clean_client = TestClient(clean_app)

    assert (
        clean_client.post("/api/v1/pos/charge", json={"amount": True, "concept": "Bool"}).status_code
        == 422
    )
    assert (
        clean_client.post(
            "/api/v1/pos/charge",
            json={"amount": 50.0, "ttl_seconds": True},
        ).status_code
        == 422
    )

    ok_charge = clean_client.post(
        "/api/v1/pos/charge",
        json={"amount": 50.0, "concept": "Audit Pub Only", "offline": True},
    )
    assert ok_charge.status_code == 201

    (clean_keys / PRIVATE_KEY_FILENAME).unlink()
    assert not (clean_keys / PRIVATE_KEY_FILENAME).exists()
    assert (clean_keys / PUBLIC_KEY_FILENAME).is_file()

    audit_resp = clean_client.get("/api/v1/pos/audit")
    assert audit_resp.status_code == 200
    assert audit_resp.json()["ok"] is True


def test_15_portability_no_hardcoded_home_paths() -> None:
    """Verifica ausencia de rutas absolutas locales de usuario en archivos .py/.sh/.md."""
    skip_dirs = {".git", ".venv", "__pycache__"}
    forbidden = (
        "/" + "home/",
        "/" + "Users/",
        "/" + "root/",
    )
    violations: list[str] = []

    for path in REPO_ROOT.rglob("*"):
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file() or path.suffix not in {".py", ".sh", ".md"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        for marker in forbidden:
            if marker in content:
                violations.append(f"{path.relative_to(REPO_ROOT)}: contains {marker!r}")

    assert violations == []
