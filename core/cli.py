"""Offline-First CoDi/Pey Payment Core & DevTool CLI."""

import hashlib
import math
import random
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import typer
from dotenv import load_dotenv
from rich.columns import Columns
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core.engine.crypto import (
    DEFAULT_KEY_DIR,
    CryptoError,
    build_voucher_payload,
    generate_keypair,
    load_keypair,
    load_or_create_keypair,
    load_public_key,
    public_key_to_hex,
    sign_voucher,
)
from core.engine.ledger import (
    DEFAULT_DB_PATH,
    FAILED_RETRY,
    PENDING_SYNC,
    REJECTED_BY_BANK,
    SYNCED,
    Ledger,
    LedgerError,
    TransactionRecord,
)
from core.sync.gateway_interface import (
    ChargeResult,
    GatewayNetworkError,
    PeyGateway,
    ProductionConfigError,
    load_production_gateway_module,
)
from core.sync.sandbox_adapter import LocalSandboxPeyGateway
from core.sync.sync_worker import SyncRunReport, SyncWorker

app = typer.Typer(
    help="Offline-First CoDi/Pey Payment Core & DevTool CLI",
    no_args_is_help=True,
)
console = Console(soft_wrap=True)

DEFAULT_MERCHANT_ID = "MERCHANT_DEMO_001"
PROD_GUIDANCE_PATHS = (
    "cloud-gateway/DEPLOY_CHECKLIST.md",
    "cloud-gateway/production_adapter.py",
    "INTEGRATION_CONTRACT.md",
)


class GatewayMode(str, Enum):
    """Supported gateway execution modes."""

    sandbox = "sandbox"
    prod = "prod"


def _status_badge(status: str) -> str:
    """Return a Rich-formatted status label."""
    styles = {
        SYNCED: f"[bold green]{status}[/bold green]",
        PENDING_SYNC: f"[bold yellow]{status}[/bold yellow]",
        FAILED_RETRY: f"[bold orange1]{status}[/bold orange1]",
        REJECTED_BY_BANK: f"[bold red]{status}[/bold red]",
    }
    return styles.get(status, status)


def _truncate_hex(value: str, prefix: int = 24, suffix: int = 8) -> str:
    """Truncate a long hex string cleanly for receipt display."""
    if len(value) <= prefix + suffix + 3:
        return value
    return f"{value[:prefix]}...{value[-suffix:]}"


def _key_fingerprint(pub_hex: str) -> str:
    """Compute a colon-separated SHA-256 fingerprint for an Ed25519 public key."""
    digest = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16].upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def _print_error_panel(title: str, message: str) -> None:
    """Render a consistent error panel."""
    console.print(Panel(f"[bold red]{message}[/bold red]", title=title, border_style="red"))


def _print_prod_error_and_exit(exc: Exception, extra_note: str | None = None) -> None:
    """Display actionable production configuration error pointing to cloud-gateway/ and exit 1."""
    lines = [f"[bold red]{exc}[/bold red]"]
    if extra_note:
        lines.append("")
        lines.append(f"[yellow]{extra_note}[/yellow]")
    lines.append("")
    lines.append("[bold]Documentación y adaptador productivo en cloud-gateway/:[/bold]")
    for path in PROD_GUIDANCE_PATHS:
        lines.append(f"  - {path}")

    console.print(
        Panel(
            "\n".join(lines),
            title="Configuración de Producción Incompleta",
            border_style="red",
        )
    )
    raise typer.Exit(code=1)


def _build_gateway(mode: GatewayMode) -> PeyGateway:
    """Instantiate the requested payment gateway."""
    if mode == GatewayMode.sandbox:
        return LocalSandboxPeyGateway()
    module = load_production_gateway_module()
    return module.ProductionPeyGateway()


def _render_receipt(record: TransactionRecord, mode_label: str) -> None:
    """Render a cryptographic payment voucher receipt."""
    payload = record.payload
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("Campo", style="bold cyan", no_wrap=True)
    table.add_column("Valor", overflow="fold")

    table.add_row("tx_id", record.id)
    table.add_row("estado", _status_badge(record.status))
    table.add_row("modo", mode_label)
    table.add_row("monto", f"${float(payload.get('amount', 0.0)):,.2f} {payload.get('currency', 'MXN')}")
    table.add_row("comercio", str(payload.get("merchant_id", "-")))
    table.add_row("concepto", str(payload.get("concept", "-")))
    table.add_row("nonce", record.nonce)
    table.add_row("row_hash", record.row_hash)
    table.add_row("signature", _truncate_hex(record.signature))
    if record.gateway_ref:
        table.add_row("gateway_ref", record.gateway_ref)
    if record.last_error:
        table.add_row("detalle", f"[red]{record.last_error}[/red]")
    table.add_row("created_at", record.created_at)

    border = "green" if record.status == SYNCED else ("red" if record.status == REJECTED_BY_BANK else "yellow")
    console.print(Panel(table, title="Recibo Criptográfico CoDi/Pey", border_style=border))


def _render_and_export_qr(
    payload: dict[str, Any],
    signature: str,
    pub_hex: str,
    public_key: Any,
    ttl: int,
    qr_out: Optional[Path],
) -> None:
    """Build, validate, export, and display a CoDi/EMVCo QR panel."""
    from core.pos.qr_codi import (
        DEFAULT_QR_EXPORT_PATH,
        DEFAULT_QR_TTL_SECONDS,
        CodiQRError,
        assert_codi_qr_valid,
        build_codi_payload,
        export_qr_artifacts,
        render_qr_terminal,
        serialize_codi_payload,
    )

    effective_ttl = ttl or DEFAULT_QR_TTL_SECONDS
    try:
        codi_payload = build_codi_payload(
            payload,
            signature,
            public_key_hex=pub_hex,
            ttl_seconds=effective_ttl,
        )
        assert_codi_qr_valid(codi_payload, payload, public_key)
        qr_string = serialize_codi_payload(codi_payload)
        qr_ascii = render_qr_terminal(qr_string)
        target_path = qr_out or DEFAULT_QR_EXPORT_PATH
        exported = export_qr_artifacts(qr_ascii, codi_payload, txt_path=target_path)
    except (CodiQRError, CryptoError, OSError, ValueError) as exc:
        _print_error_panel("Error generando QR CoDi", str(exc))
        raise typer.Exit(code=1)

    meta = Text(
        f"\nreference: {codi_payload.get('reference', '-')}\n"
        f"expires_at: {codi_payload['expires_at']}\n"
        f"exportado: {exported.get('txt', str(target_path))}",
        style="cyan",
    )
    console.print(
        Panel(
            Group(Text(qr_ascii, no_wrap=True), meta),
            title="QR CoDi Offline (EMVCo + Ed25519)",
            border_style="cyan",
        )
    )


def _render_sync_report(report: SyncRunReport, cycle: Optional[int] = None) -> None:
    """Render a Rich summary and item table for a sync cycle."""
    title = f"Sincronización FIFO (Ciclo {cycle})" if cycle is not None else "Sincronización FIFO"
    reach_label = "[bold green]ONLINE[/bold green]" if report.gateway_reachable else "[bold red]OFFLINE[/bold red]"
    summary = (
        f"Gateway: {reach_label} | Procesadas: [bold]{report.processed}[/bold] | "
        f"Synced: [green]{report.synced}[/green] | "
        f"Rechazadas: [red]{report.rejected}[/red] | "
        f"Reintento: [yellow]{report.failed_retry}[/yellow]"
    )
    console.print(Panel(summary, title=title, border_style="cyan"))

    if not report.items:
        return

    table = Table(title="Resultados del lote FIFO")
    table.add_column("tx_id", style="cyan", no_wrap=True)
    table.add_column("Anterior", no_wrap=True)
    table.add_column("Nuevo", no_wrap=True)
    table.add_column("Idempotency-Key", no_wrap=True)
    table.add_column("gateway_ref", no_wrap=True)
    table.add_column("Error / Nota", overflow="fold")

    for item in report.items:
        table.add_row(
            item.tx_id,
            _status_badge(item.previous_status),
            _status_badge(item.new_status),
            item.idempotency_key,
            item.gateway_ref or "-",
            item.error or "-",
        )
    console.print(table)


@app.callback()
def main() -> None:
    """Load optional .env configuration before executing commands."""
    load_dotenv(override=False)


@app.command()
def init(
    force: bool = typer.Option(False, "--force", help="Sobrescribe el par de llaves Ed25519 si ya existe."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
    key_dir: Path = typer.Option(DEFAULT_KEY_DIR, "--key-dir", envvar="CODI_KEY_DIR", help="Directorio de llaves Ed25519."),
) -> None:
    """Inicializa el ledger SQLite en modo WAL y genera el par de llaves Ed25519."""
    key_status = "GENERADA (nueva identidad Ed25519)"
    try:
        _, public_key = generate_keypair(key_dir=key_dir, overwrite=force)
        if force:
            key_status = "REGENERADA (--force)"
    except FileExistsError:
        _, public_key = load_keypair(key_dir=key_dir)
        key_status = "EXISTENTE (usa --force para rotar)"
    except (CryptoError, OSError) as exc:
        _print_error_panel("Error en inicialización de llaves", str(exc))
        raise typer.Exit(code=1)

    try:
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
    except LedgerError as exc:
        _print_error_panel("Error en inicialización del ledger", str(exc))
        raise typer.Exit(code=1)

    pub_hex = public_key_to_hex(public_key)
    fingerprint = _key_fingerprint(pub_hex)

    info = Table(show_header=False, box=None, pad_edge=False)
    info.add_column("Campo", style="bold cyan", no_wrap=True)
    info.add_column("Valor", overflow="fold")
    info.add_row("Estado de llaves", key_status)
    info.add_row("Directorio llaves", str(key_dir))
    info.add_row("Fingerprint SHA-256", fingerprint)
    info.add_row("Llave pública (hex)", pub_hex)
    info.add_row("Ledger SQLite (WAL)", str(db_path))

    console.print(Panel(info, title="Terminal CoDi Offline-First Inicializada", border_style="green"))


@app.command()
def pay(
    amount: float = typer.Option(..., "--amount", help="Monto a cobrar en MXN (mayor a 0)."),
    offline: bool = typer.Option(False, "--offline", help="Guarda el voucher firmado en PENDING_SYNC sin contactar al gateway."),
    simulate_reject: bool = typer.Option(False, "--simulate-reject", help="Simula rechazo bancario (40002 INSUFFICIENT_FUNDS) en sandbox."),
    concept: str = typer.Option("Cobro CoDi Offline", "--concept", help="Concepto del cobro."),
    merchant_id: str = typer.Option(DEFAULT_MERCHANT_ID, "--merchant-id", envvar="MERCHANT_ID", help="Identificador del comercio."),
    mode: GatewayMode = typer.Option(GatewayMode.sandbox, "--mode", help="Modo de gateway cuando no es --offline."),
    qr: bool = typer.Option(False, "--qr", help="Muestra código QR CoDi compacto en consola y lo exporta."),
    ttl: int = typer.Option(300, "--ttl", help="Tiempo de vida del voucher/QR en segundos (>0)."),
    qr_out: Optional[Path] = typer.Option(None, "--qr-out", help="Ruta de archivo para exportar el QR CoDi."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
    key_dir: Path = typer.Option(DEFAULT_KEY_DIR, "--key-dir", envvar="CODI_KEY_DIR", help="Directorio de llaves Ed25519."),
) -> None:
    """Crea, firma con Ed25519 y registra un cobro CoDi en el ledger local."""
    if not math.isfinite(amount) or amount <= 0:
        _print_error_panel("Monto inválido", f"El monto debe ser un número finito mayor a 0 (recibido: {amount}).")
        raise typer.Exit(code=1)
    if ttl <= 0:
        _print_error_panel("TTL inválido", f"--ttl debe ser mayor a 0 (recibido: {ttl}).")
        raise typer.Exit(code=1)

    try:
        private_key, public_key = load_or_create_keypair(key_dir=key_dir)
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
        payload = build_voucher_payload(
            amount=amount,
            merchant_id=merchant_id,
            concept=concept,
            ttl_seconds=ttl,
            simulate_reject=simulate_reject,
        )
        signature = sign_voucher(payload, private_key)
        pub_hex = public_key_to_hex(public_key)
        record = ledger.record_transaction(payload, signature, pub_hex)
    except (CryptoError, LedgerError, ValueError) as exc:
        _print_error_panel("Error registrando cobro", str(exc))
        raise typer.Exit(code=1)

    if offline:
        _render_receipt(record, mode_label="offline (PENDING_SYNC)")
        if qr:
            _render_and_export_qr(payload, signature, pub_hex, public_key, ttl, qr_out)
        return

    if mode == GatewayMode.prod:
        try:
            gateway = _build_gateway(GatewayMode.prod)
            SyncWorker(ledger, gateway).sync_once()
        except (ProductionConfigError, NotImplementedError) as exc:
            _print_prod_error_and_exit(
                exc,
                extra_note=f"El voucher {record.id} quedó resguardado localmente en estado PENDING_SYNC.",
            )
    else:
        SyncWorker(ledger, LocalSandboxPeyGateway()).sync_once()

    updated = ledger.get_transaction(record.id) or record
    _render_receipt(updated, mode_label=mode.value)
    if qr:
        _render_and_export_qr(payload, signature, pub_hex, public_key, ttl, qr_out)


@app.command()
def sync(
    daemon: bool = typer.Option(False, "--daemon", help="Ejecuta ciclos continuos de sincronización."),
    interval: float = typer.Option(5.0, "--interval", help="Intervalo entre ciclos en modo --daemon (segundos)."),
    mode: GatewayMode = typer.Option(GatewayMode.sandbox, "--mode", help="Gateway destino (sandbox o prod)."),
    max_cycles: Optional[int] = typer.Option(None, "--max-cycles", help="Número máximo de ciclos en modo --daemon."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
) -> None:
    """Sincroniza en orden FIFO estricto las transacciones pendientes hacia Pey."""
    if interval <= 0:
        _print_error_panel("Intervalo inválido", "--interval debe ser mayor a 0.")
        raise typer.Exit(code=1)
    if max_cycles is not None and max_cycles <= 0:
        _print_error_panel("Límite de ciclos inválido", "--max-cycles debe ser mayor a 0.")
        raise typer.Exit(code=1)

    try:
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
    except LedgerError as exc:
        _print_error_panel("Error al abrir ledger", str(exc))
        raise typer.Exit(code=1)

    try:
        gateway = _build_gateway(mode)
    except (ProductionConfigError, NotImplementedError) as exc:
        _print_prod_error_and_exit(exc)

    worker = SyncWorker(ledger=ledger, gateway=gateway)

    if not daemon:
        try:
            report = worker.sync_once()
        except (ProductionConfigError, NotImplementedError) as exc:
            _print_prod_error_and_exit(exc)
        _render_sync_report(report)
        return

    cycle_counter = 0

    def _on_cycle(report: SyncRunReport) -> None:
        nonlocal cycle_counter
        cycle_counter += 1
        _render_sync_report(report, cycle=cycle_counter)

    try:
        reports = worker.run_daemon(
            interval_seconds=interval,
            max_cycles=max_cycles,
            on_cycle=_on_cycle,
        )
    except (ProductionConfigError, NotImplementedError) as exc:
        _print_prod_error_and_exit(exc)
    except KeyboardInterrupt:
        console.print("[yellow]Sync daemon detenido por el usuario.[/yellow]")
        return

    total_synced = sum(r.synced for r in reports)
    total_rejected = sum(r.rejected for r in reports)
    console.print(
        Panel(
            f"Ciclos ejecutados: {len(reports)} | Synced: {total_synced} | Rechazadas: {total_rejected}",
            title="Resumen Daemon Sync",
            border_style="cyan",
        )
    )


@app.command()
def audit(
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
    key_dir: Optional[Path] = typer.Option(
        None,
        "--key-dir",
        help="Directorio de llaves Ed25519 para validar expected_public_key_hex contra ataques rogue-key.",
    ),
) -> None:
    """Verifica la integridad criptográfica completa (SHA-256 + Ed25519) del ledger."""
    expected_pub_hex: Optional[str] = None
    if key_dir is not None:
        try:
            public_key = load_public_key(key_dir=key_dir)
            expected_pub_hex = public_key_to_hex(public_key)
        except (CryptoError, FileNotFoundError, OSError) as exc:
            _print_error_panel("Error al cargar llave pública para auditoría", str(exc))
            raise typer.Exit(code=1)

    try:
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
        report = (
            ledger.verify_chain_integrity(expected_public_key_hex=expected_pub_hex)
            if expected_pub_hex is not None
            else ledger.verify_chain_integrity()
        )
    except LedgerError as exc:
        _print_error_panel("Error al auditar ledger", str(exc))
        raise typer.Exit(code=1)

    if report.ok:
        console.print(
            Panel(
                f"[bold green]INTEGRIDAD VERIFICADA[/bold green]\n"
                f"Registros verificados: {report.verified_records}/{report.total_records}\n"
                f"head_hash: {report.head_hash}",
                title="Auditoría Criptográfica del Ledger",
                border_style="green",
            )
        )
        return

    issue_table = Table(title="Anomalías Detectadas en Auditoría", border_style="red")
    issue_table.add_column("seq", style="bold red", no_wrap=True)
    issue_table.add_column("tx_id", style="cyan", no_wrap=True)
    issue_table.add_column("reason", overflow="fold")

    for issue in report.issues:
        issue_table.add_row(
            str(issue.seq) if issue.seq is not None else "-",
            issue.tx_id or "-",
            issue.reason,
        )

    console.print(
        Panel(
            f"[bold red]INTEGRIDAD COMPROMETIDA[/bold red] — "
            f"Verificados {report.verified_records}/{report.total_records} registros. "
            f"Se detectaron {len(report.issues)} problema(s).",
            title="Auditoría Criptográfica del Ledger",
            border_style="red",
        )
    )
    console.print(issue_table)
    raise typer.Exit(code=1)


@app.command()
def status(
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
) -> None:
    """Muestra métricas del ledger y el listado completo de transacciones."""
    try:
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
        metrics = ledger.get_metrics()
        records = ledger.list_transactions()
    except LedgerError as exc:
        _print_error_panel("Error al consultar estado", str(exc))
        raise typer.Exit(code=1)

    cards = [
        Panel(
            f"[bold]{metrics['total_count']}[/bold]\nTotal registros",
            title="Ledger",
            border_style="cyan",
        ),
        Panel(
            f"[bold yellow]{metrics['pending_count']}[/bold yellow] pendientes / "
            f"[bold orange1]{metrics['failed_retry_count']}[/bold orange1] reintento\n"
            f"${metrics['pending_amount_mxn']:,.2f} MXN",
            title="Por Sincronizar",
            border_style="yellow",
        ),
        Panel(
            f"[bold green]{metrics['synced_count']}[/bold green] synced\n"
            f"${metrics['synced_amount_mxn']:,.2f} MXN",
            title="Liquidados",
            border_style="green",
        ),
        Panel(
            f"[bold red]{metrics['rejected_count']}[/bold red] rechazados\n"
            f"${metrics['rejected_amount_mxn']:,.2f} MXN",
            title="Rechazados",
            border_style="red",
        ),
    ]
    console.print(Columns(cards))

    table = Table(title=f"Transacciones ({db_path})")
    table.add_column("seq", justify="right", min_width=3, no_wrap=True)
    table.add_column("tx_id", style="cyan", min_width=14, overflow="fold")
    table.add_column("amount", justify="right", min_width=8, no_wrap=True)
    table.add_column("status", min_width=12, overflow="fold")
    table.add_column("retry_count", justify="right", min_width=5)
    table.add_column("row_hash[:12]", style="magenta", min_width=12, overflow="fold")
    table.add_column("gateway_ref", min_width=11, overflow="fold")
    table.add_column("created_at", min_width=11, overflow="fold")

    for rec in records:
        amount_val = rec.payload.get("amount", 0.0)
        table.add_row(
            str(rec.seq),
            rec.id,
            f"${float(amount_val):,.2f}",
            _status_badge(rec.status),
            str(rec.retry_count),
            rec.row_hash[:12],
            rec.gateway_ref or "-",
            rec.created_at,
        )

    console.print(table)


@app.command("prod-check")
def prod_check() -> None:
    """Audita las variables de entorno y requisitos obligatorios para el adaptador productivo."""
    try:
        module = load_production_gateway_module()
        results = module.audit_environment()
    except (ProductionConfigError, FileNotFoundError, ImportError, OSError) as exc:
        _print_prod_error_and_exit(exc)

    table = Table(title="Auditoría de Entorno Productivo (cloud-gateway)")
    table.add_column("Variable / Requisito", style="bold cyan", no_wrap=True)
    table.add_column("Estado", no_wrap=True)
    table.add_column("Detalle", overflow="fold")

    failed: list[Any] = []
    for check in results:
        if check.ok:
            badge = "[bold green]\\[PASS][/bold green]"
        else:
            badge = "[bold red]\\[FAIL][/bold red]"
            failed.append(check)
        table.add_row(check.key, badge, check.detail)

    console.print(table)

    if failed:
        missing_lines = [f"  - {item.key}: {item.detail}" for item in failed]
        console.print(
            Panel(
                "[bold red]Faltan requisitos obligatorios para operar en modo producción:[/bold red]\n"
                + "\n".join(missing_lines)
                + "\n\n[bold]Siguientes pasos:[/bold]\n"
                + "  - Revisa cloud-gateway/DEPLOY_CHECKLIST.md\n"
                + "  - Consulta INTEGRATION_CONTRACT.md\n"
                + "  - Completa los endpoints en cloud-gateway/production_adapter.py",
                title="prod-check FALLIDO",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    console.print(
        Panel(
            "[bold green]Todas las variables y validaciones de entorno productivo pasaron.[/bold green]\n"
            "Consulta cloud-gateway/DEPLOY_CHECKLIST.md e INTEGRATION_CONTRACT.md antes de activar tráfico real.",
            title="prod-check OK",
            border_style="green",
        )
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Host de escucha para el puente HTTP POS."),
    port: int = typer.Option(8080, "--port", help="Puerto de escucha para el puente HTTP POS."),
    mode: GatewayMode = typer.Option(GatewayMode.sandbox, "--mode", help="Modo de gateway por defecto (sandbox o prod)."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
    key_dir: Path = typer.Option(DEFAULT_KEY_DIR, "--key-dir", envvar="CODI_KEY_DIR", help="Directorio de llaves Ed25519."),
) -> None:
    """Inicia el servidor HTTP local FastAPI del puente POS."""
    if port <= 0 or port > 65535:
        _print_error_panel("Puerto inválido", f"--port debe estar entre 1 y 65535 (recibido: {port}).")
        raise typer.Exit(code=1)

    if mode == GatewayMode.prod:
        try:
            _build_gateway(GatewayMode.prod)
        except (ProductionConfigError, NotImplementedError, FileNotFoundError, ImportError) as exc:
            _print_prod_error_and_exit(exc)

    try:
        load_or_create_keypair(key_dir=key_dir)
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
    except (CryptoError, LedgerError, OSError) as exc:
        _print_error_panel("Error al preparar puente POS", str(exc))
        raise typer.Exit(code=1)

    base_url = f"http://{host}:{port}"
    endpoints = "\n".join(
        [
            f"[bold cyan]Base URL:[/bold cyan] {base_url} | Modo: [bold]{mode.value}[/bold]",
            f"[bold cyan]Ledger:[/bold cyan] {db_path} | [bold cyan]Keys:[/bold cyan] {key_dir}",
            "",
            f"  [green]POST[/green] {base_url}/api/v1/pos/charge",
            f"  [blue]GET [/blue] {base_url}/api/v1/pos/ledger",
            f"  [green]POST[/green] {base_url}/api/v1/pos/sync",
            f"  [blue]GET [/blue] {base_url}/api/v1/pos/audit",
            f"  [blue]GET [/blue] {base_url}/api/v1/pos/health",
        ]
    )
    console.print(Panel(endpoints, title="Puente HTTP POS Local (FastAPI)", border_style="cyan"))

    import uvicorn

    from core.pos.local_api import create_pos_app

    pos_app = create_pos_app(db_path=db_path, key_dir=key_dir, gateway_mode=mode.value)
    uvicorn.run(pos_app, host=host, port=port, log_level="info")


@app.command()
def chaos(
    tx_count: int = typer.Option(10, "--tx-count", help="Cantidad de cobros offline a simular (>0)."),
    drop_rate: float = typer.Option(0.4, "--drop-rate", help="Probabilidad de caída transitoria [0.0, 1.0)."),
    reject_rate: float = typer.Option(0.2, "--reject-rate", help="Fracción de cobros con rechazo bancario [0.0, 1.0]."),
    seed: int = typer.Option(42, "--seed", help="Semilla determinista para el generador pseudoaleatorio."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db-path", envvar="CODI_DB_PATH", help="Ruta al ledger SQLite."),
    key_dir: Path = typer.Option(DEFAULT_KEY_DIR, "--key-dir", envvar="CODI_KEY_DIR", help="Directorio de llaves Ed25519."),
) -> None:
    """Simula caos de red determinista sobre un lote offline verificando FIFO, idempotencia e integridad."""
    if tx_count <= 0:
        _print_error_panel("tx-count inválido", f"--tx-count debe ser mayor a 0 (recibido: {tx_count}).")
        raise typer.Exit(code=1)
    if not math.isfinite(drop_rate) or not (0.0 <= drop_rate < 1.0):
        _print_error_panel("drop-rate inválido", f"--drop-rate debe cumplir 0.0 <= drop_rate < 1.0 (recibido: {drop_rate}).")
        raise typer.Exit(code=1)
    if not math.isfinite(reject_rate) or not (0.0 <= reject_rate <= 1.0):
        _print_error_panel("reject-rate inválido", f"--reject-rate debe cumplir 0.0 <= reject_rate <= 1.0 (recibido: {reject_rate}).")
        raise typer.Exit(code=1)

    class ChaosSandboxPeyGateway(LocalSandboxPeyGateway):
        """Deterministic chaos sandbox gateway injecting transient network drops."""

        name: str = "CHAOS_SANDBOX"

        def __init__(self, rate: float, rng_seed: int) -> None:
            super().__init__(online=True)
            self._drop_rate = rate
            self._rng = random.Random(rng_seed)
            self._drops_per_tx: dict[str, int] = {}
            self.network_drops = 0
            self.gateway_calls = 0
            self.idempotency_hits = 0

        def create_codi_charge(
            self,
            voucher: dict[str, Any],
            idempotency_key: str | None = None,
        ) -> ChargeResult:
            self.gateway_calls += 1
            tx_id = str(voucher["tx_id"])
            key = idempotency_key or tx_id

            if key in self._idempotency_cache:
                self.idempotency_hits += 1
                return super().create_codi_charge(voucher, idempotency_key=key)

            drops_for_tx = self._drops_per_tx.get(tx_id, 0)
            if drops_for_tx < 3 and self._rng.random() < self._drop_rate:
                self._drops_per_tx[tx_id] = drops_for_tx + 1
                self.network_drops += 1
                raise GatewayNetworkError(
                    f"Chaos simulated network drop #{drops_for_tx + 1} for tx {tx_id}"
                )

            return super().create_codi_charge(voucher, idempotency_key=key)

    try:
        private_key, public_key = load_or_create_keypair(key_dir=key_dir)
        pub_hex = public_key_to_hex(public_key)
        ledger = Ledger(db_path=db_path)
        ledger.initialize()
    except (CryptoError, LedgerError, OSError) as exc:
        _print_error_panel("Error al inicializar entorno chaos", str(exc))
        raise typer.Exit(code=1)

    initial_count = len(ledger.list_transactions())
    reject_target = round(tx_count * reject_rate)
    reject_indices = (
        {(idx * tx_count) // reject_target for idx in range(reject_target)}
        if reject_target > 0
        else set()
    )

    created_records: list[TransactionRecord] = []
    for idx in range(tx_count):
        payload = build_voucher_payload(
            amount=round(50.0 + idx * 17.25, 2),
            concept=f"Chaos CoDi #{idx + 1}",
            simulate_reject=(idx in reject_indices),
        )
        sig = sign_voucher(payload, private_key)
        created_records.append(ledger.record_transaction(payload, sig, pub_hex))

    chaos_gw = ChaosSandboxPeyGateway(rate=drop_rate, rng_seed=seed)
    worker = SyncWorker(
        ledger=ledger,
        gateway=chaos_gw,
        max_retries=max(20, tx_count * 4),
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    )

    max_cycles = max(10, tx_count * 5)
    cycles = 0
    while ledger.get_pending_transactions() and cycles < max_cycles:
        cycles += 1
        worker.sync_once()

    final_by_id = {tx.id: tx for tx in ledger.list_transactions()}
    synced_candidates = [
        final_by_id[rec.id]
        for rec in created_records
        if final_by_id[rec.id].status == SYNCED
    ]
    probe_tx = synced_candidates[0] if synced_candidates else final_by_id[created_records[0].id]
    idemp_result = chaos_gw.create_codi_charge(probe_tx.payload, idempotency_key=probe_tx.id)
    idempotency_ok = idemp_result.gateway_ref == probe_tx.gateway_ref

    all_txs = ledger.list_transactions()
    metrics = ledger.get_metrics()
    audit_report = ledger.verify_chain_integrity()
    unique_ids = len({tx.id for tx in all_txs})
    unique_nonces = len({tx.nonce for tx in all_txs})
    duplicates = len(all_txs) - min(unique_ids, unique_nonces)
    total_retries = sum(tx.retry_count for tx in all_txs)

    invariants_ok = (
        len(all_txs) == initial_count + tx_count
        and duplicates == 0
        and metrics["pending_count"] == 0
        and metrics["failed_retry_count"] == 0
        and idempotency_ok
        and audit_report.ok
    )

    summary_table = Table(title=f"Simulación Chaos FIFO (seed={seed}, drop_rate={drop_rate}, reject_rate={reject_rate})")
    summary_table.add_column("Métrica", style="bold cyan", no_wrap=True)
    summary_table.add_column("Valor", overflow="fold")
    summary_table.add_row("Transacciones creadas", str(tx_count))
    summary_table.add_row("Ciclos ejecutados", str(cycles))
    summary_table.add_row("Llamadas al gateway", str(chaos_gw.gateway_calls))
    summary_table.add_row("Caídas de red inyectadas", str(chaos_gw.network_drops))
    summary_table.add_row("Reintentos totales", str(total_retries))
    summary_table.add_row("Hits de idempotencia", str(chaos_gw.idempotency_hits))
    summary_table.add_row("SYNCED", f"[green]{metrics['synced_count']}[/green]")
    summary_table.add_row("REJECTED_BY_BANK", f"[red]{metrics['rejected_count']}[/red]")
    summary_table.add_row("Duplicados", str(duplicates))
    summary_table.add_row(
        "Integridad SHA-256",
        "[bold green]OK[/bold green]" if audit_report.ok else "[bold red]FAIL[/bold red]",
    )

    console.print(
        Panel(
            summary_table,
            title="Chaos Engineering Report — CoDi/Pey FIFO",
            border_style="green" if invariants_ok else "red",
        )
    )

    if not invariants_ok:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
