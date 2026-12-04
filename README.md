# Offline-First CoDi/Pey Payment Core & DevTool CLI

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-POS%20Bridge-009688?logo=fastapi&logoColor=white)
![SQLite WAL + SHA-256](https://img.shields.io/badge/SQLite-WAL%20%2B%20SHA--256-003B57?logo=sqlite&logoColor=white)
![Crypto: Ed25519](https://img.shields.io/badge/Crypto-Ed25519%20Offline--First-6f42c1)
![Tests: 30 passed](https://img.shields.io/badge/tests-30%20passed-brightgreen?logo=pytest&logoColor=white)
![Hackatón México 2026](https://img.shields.io/badge/Hackat%C3%B3n-M%C3%A9xico%202026-FF6B00)
[![Pey.Build](https://img.shields.io/badge/Pey-Build-0F172A)](https://pey.build)

Motor de pagos **offline-first** para cobros CoDi/Pey diseñado para operar en campo o puntos de venta con conectividad intermitente o nula, acompañado de un **POS Bridge HTTP local** (`127.0.0.1:8080`), generación de **QR CoDi/EMVCo**, simulador **Chaos CLI** y verificación estricta previa a producción.

> Entra directamente a **[HANDOFF_COMPANERO.md](HANDOFF_COMPANERO.md)** y **[INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md)**. El trabajo de esta carpeta y core/ esta completado.

---

## Inicio Rápido en 3 Comandos

```bash
# 1. Inicializar identidad Ed25519 (.codi_keys/) y Ledger SQLite WAL (ledger.db)
.venv/bin/python -m core.cli init

# 2. Emitir un cobro en modo avión con QR CoDi en consola (TTL 300s)
.venv/bin/python -m core.cli pay --amount 185.50 --offline --qr --ttl 300 --concept "Cafe Especialidad"

# 3. Levantar el POS Bridge HTTP local para frontend/UI (o ejecutar la demo automática)
.venv/bin/python -m core.cli serve --host 127.0.0.1 --port 8080
```

Demo automatizada de extremo a extremo (< 5 segundos reales):

```bash
bash scripts/demo_offline.sh
```

---

## Resumen del proyecto

El sistema separa por completo la operación crítica en dispositivo (100 % funcional sin conexión a internet) del puente productivo hacia la pasarela bancaria:

- **Emisión y custodia offline:** Cada cobro genera un payload JSON canónico con `tx_id` (UUIDv4), `nonce` único anti-replay y ventana de expiración (`--ttl`), firmado localmente con llave privada **Ed25519**.
- **QR CoDi/EMVCo offline:** Construye payloads compatibles CoDi (`standard: "CoDi-EMVCo-Offline-v1"`), renderiza códigos QR compactos en terminal con bloques Unicode y exporta artefactos TXT/JSON/PNG.
- **Ledger inmutable en SQLite WAL:** Cada transacción se encadena criptográficamente mediante **SHA-256** (`prev_hash -> row_hash`) sobre SQLite configurado en modo `WAL` (`PRAGMA synchronous=FULL`).
- **Sincronización Store-and-Forward FIFO:** Al recuperar conectividad, `SyncWorker` vacía la cola en orden estricto (`seq ASC`) enviando `Idempotency-Key = tx_id` y aplicando *backoff* exponencial acotado ante caídas transitorias.
- **POS Bridge HTTP local (`serve`):** Expone 5 endpoints REST con CORS habilitado en `http://127.0.0.1:8080` para que cualquier UI web/móvil cobre offline, consulte el ledger, sincronice y audite sin acoplarse al código interno.
- **Chaos Engineering integrado (`chaos`):** Simula lotes con cortes de red aleatorios y rechazos bancarios para comprobar convergencia FIFO, cero duplicados e integridad SHA-256.
- **Modo Sandbox local y frontera productiva:** Incluye `LocalSandboxPeyGateway` para pruebas deterministas y aísla las credenciales reales, KYC y webhooks en `cloud-gateway/`.

## Arquitectura Offline-First (`core` vs `cloud-gateway`)

```mermaid
flowchart LR
    UI["Frontend POS / CLI"] -->|"HTTP JSON (127.0.0.1:8080)"| Bridge["POS Bridge (FastAPI)"]
    UI -->|"Comandos CLI"| Core["Terminal Offline (/core)"]
    Bridge --> Core

    subgraph Offline["Núcleo Offline-First (/core)"]
        direction TB
        Crypto["Ed25519 + JSON Canónico"] --> Ledger["SQLite WAL + Cadena SHA-256"]
        Crypto --> QR["QR CoDi / EMVCo + TTL"]
        Ledger -->|"Cola FIFO (seq ASC)"| Worker["SyncWorker (Idempotency-Key + Backoff)"]
    end

    Core --> Crypto
    Worker -->|"Modo sandbox"| Sandbox["LocalSandboxPeyGateway"]
    Worker -->|"Modo prod (HTTPS + TLS)"| CloudGW["Frontera /cloud-gateway/"]

    subgraph Prod["Despliegue Productivo (/cloud-gateway/)"]
        direction TB
        ProdAdapter["ProductionPeyGateway (CLABE + prod-check)"] --> PeyAPI["API Productiva Pey / SPEI"]
        PeyAPI -->|"HMAC-SHA256 Webhook"| WebhookSrv["webhook_server.py (HTTPS)"]
    end

    CloudGW --> ProdAdapter
    WebhookSrv -->|"Actualización atómica (SYNCED / REJECTED_BY_BANK)"| Ledger
```

### Endpoints del POS Bridge Local (`http://127.0.0.1:8080`)

| Método | Ruta | Código Éxito | Propósito |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/pos/charge` | `201` | Emite voucher Ed25519, lo persiste en SQLite WAL (`PENDING_SYNC`), genera QR CoDi y sincroniza si `offline=false`. |
| `GET` | `/api/v1/pos/ledger` | `200` | Devuelve métricas del ledger y listado paginado de transacciones (`limit`, `offset`, `status`). |
| `POST` | `/api/v1/pos/sync` | `200` | Ejecuta un ciclo FIFO de `SyncWorker` contra `sandbox` o `prod`. |
| `GET` | `/api/v1/pos/audit` | `200` | Verifica la cadena SHA-256 y las firmas Ed25519 de todo el ledger (`verify_chain_integrity`). |
| `GET` | `/api/v1/pos/health` | `200` | Reporta el estado del motor local, modo activo y verificación de entorno productivo (`prod-check`). |

## Requisitos de hardware y stack

- **Hardware:** Cualquier terminal Linux, macOS, Windows o nodo edge (ej. Raspberry Pi / POS ligero) sin requerimiento de conectividad permanente; almacenamiento local para SQLite WAL.
- **Python:** Python **3.11+** (compatible y probado con Python 3.14).
- **Dependencias principales (`requirements.txt`):**
  - `cryptography` (firmas Ed25519 y serialización PEM)
  - `typer` y `rich` (DevTool CLI con paneles y tablas)
  - `fastapi`, `uvicorn` y `httpx` (POS Bridge local, receptor de webhooks y cliente HTTP productivo)
  - `qrcode` (generación de QR CoDi en terminal y PNG sin Pillow)
  - `python-dotenv` (carga de configuración `.env`)
  - `pytest` (pruebas automatizadas)

## Estructura del repositorio (`/core` vs `/cloud-gateway`)

```text
.
├── core/                         # Motor offline-first, POS Bridge y CLI (cero dependencia de red obligatoria)
│   ├── cli.py                    # DevTool CLI (init, pay, sync, audit, status, prod-check, serve, chaos)
│   ├── engine/
│   │   ├── crypto.py             # Llaves Ed25519, JSON canónico y firma/verificación de vouchers
│   │   └── ledger.py             # Ledger SQLite WAL encadenado con SHA-256 y protección anti-replay
│   ├── pos/
│   │   ├── qr_codi.py            # Payload CoDi/EMVCo, validación TTL, QR terminal y PNG
│   │   └── local_api.py          # POS Bridge FastAPI en 127.0.0.1:8080 (/api/v1/pos/*)
│   └── sync/
│       ├── gateway_interface.py  # Contrato PeyGateway, ChargeResult y carga de producción
│       ├── sandbox_adapter.py    # LocalSandboxPeyGateway (simulación offline, caídas y rechazos)
│       └── sync_worker.py        # Cola FIFO idempotente con backoff exponencial
├── cloud-gateway/                # Frontera productiva desplegada por el integrante mayor de edad
│   ├── production_adapter.py     # Validación estricta de entorno/CLABE y esqueleto ProductionPeyGateway
│   ├── webhook_server.py         # Servidor FastAPI (/health, /webhooks/pey) con verificación HMAC-SHA256
│   └── DEPLOY_CHECKLIST.md       # Lista de verificación operativa para salida a producción
├── scripts/
│   └── demo_offline.sh           # Demo E2E cronometrada (<60s) para presentación
├── tests/
│   ├── test_offline_flow.py      # Suite Fase 1: offline, anti-replay, tamper, FIFO, prod-check y webhooks
│   ├── test_phase2_pos.py        # Suite Fase 2: QR CoDi/TTL, POS Bridge API, chaos CLI y pay --qr
│   └── test_security_audit.py    # Suite Zero-Trust: concurrencia WAL, SSRF, HMAC, tamper QR y portabilidad
├── .env.example                  # Plantilla de variables de entorno
├── HANDOFF_COMPANERO.md          # Manual de relevo técnico para UI, cloud-gateway y video demo
├── INTEGRATION_CONTRACT.md       # Contrato técnico, pilares de auditoría y responsabilidades
├── pyproject.toml                # Configuración de pytest
└── requirements.txt              # Dependencias del proyecto
```

## Instalación con `.venv`

Se recomienda usar `uv` (o `python3 -m venv`):

```bash
# 1. Crear entorno virtual
uv venv .venv --python python3

# 2. Activar entorno virtual
source .venv/bin/activate

# 3. Instalar dependencias
uv pip install --python .venv/bin/python -r requirements.txt

# 4. Copiar plantilla de variables de entorno (opcional para personalizar rutas/modo)
cp .env.example .env
```

Sin `uv`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Variables locales respetadas por defecto por el CLI y el POS Bridge:
- `CODI_DB_PATH` (default: `ledger.db`)
- `CODI_KEY_DIR` (default: `.codi_keys`)
- `MERCHANT_ID` (default: `MERCHANT_DEMO_001`)
- `PEY_MODE` (default: `sandbox`)

## Guía de subcomandos CLI

Todos los subcomandos se invocan con:

```bash
.venv/bin/python -m core.cli <subcomando> [opciones]
```

### 1. `init` — Inicializar llaves Ed25519 y ledger WAL

```bash
.venv/bin/python -m core.cli init [--force] [--db-path ledger.db] [--key-dir .codi_keys]
```

- `--force`: sobrescribe las llaves existentes si ya fueron creadas.
- `--db-path`, `--key-dir`: rutas de ledger y llaves.

### 2. `pay` — Emitir un cobro CoDi firmado (con QR opcional)

```bash
.venv/bin/python -m core.cli pay --amount 120.50 --offline --qr --ttl 300 --concept "Café de olla"
```

Opciones principales:
- `--amount <float>` *(requerido, > 0)*: monto en MXN (normalizado a 2 decimales).
- `--offline`: guarda el cobro localmente en `PENDING_SYNC` sin contactar a la pasarela.
- `--qr`: construye el payload CoDi/EMVCo, lo valida, renderiza el QR compacto en consola y lo exporta.
- `--ttl <int>`: tiempo de vida del voucher/QR en segundos (default: `300`, debe ser `> 0`).
- `--qr-out <path>`: ruta personalizada para exportar el QR (cuando `--qr` es activo y no se especifica, exporta a `$TMPDIR/last_codi_qr.txt` o `/tmp/last_codi_qr.txt`).
- `--simulate-reject`: marca el voucher para simular un rechazo bancario (`REJECTED_BY_BANK`) en sandbox.
- `--concept <str>`: descripción del cobro (default: `"Cobro CoDi Offline"`).
- `--merchant-id <str>`: identificador de comercio (default: `MERCHANT_ID` o `MERCHANT_DEMO_001`).
- `--mode <sandbox|prod>`: pasarela a utilizar cuando no se usa `--offline` (default: `sandbox`).
- `--db-path`, `--key-dir`: rutas personalizadas de ledger y llaves.

### 3. `sync` — Sincronizar cola FIFO pendiente

```bash
# Sincronización única contra sandbox
.venv/bin/python -m core.cli sync --mode sandbox

# Modo demonio continuo
.venv/bin/python -m core.cli sync --daemon --interval 5.0 --max-cycles 3
```

### 4. `audit` — Verificar integridad criptográfica del ledger

```bash
.venv/bin/python -m core.cli audit [--db-path ledger.db] [--key-dir .codi_keys]
```

Retorna código de salida `0` si la cadena es íntegra o `1` mostrando una tabla detallada con cada anomalía detectada (`seq`, `tx_id`, `reason`). Al pasar `--key-dir`, valida además que cada firma pertenezca a `terminal_ed25519.pub.pem` (protección contra llaves no autorizadas).

### 5. `status` — Consultar métricas y transacciones

```bash
.venv/bin/python -m core.cli status [--db-path ledger.db]
```

### 6. `prod-check` — Auditar requisitos de producción

```bash
.venv/bin/python -m core.cli prod-check
```

Valida `PEY_API_KEY`, `PEY_SECRET`, `CLABE_RECEPTORA`, `WEBHOOK_SECRET`, `PEY_API_BASE_URL` y `WEBHOOK_PUBLIC_URL`. Si falta algún requisito o contiene placeholders, imprime `[FAIL]` y sale con código `1`.

### 7. `serve` — Levantar el POS Bridge HTTP local

```bash
.venv/bin/python -m core.cli serve --host 127.0.0.1 --port 8080 --mode sandbox
```

Opciones:
- `--host <str>`: dirección de escucha (default: `127.0.0.1`).
- `--port <int>`: puerto HTTP (default: `8080`).
- `--mode <sandbox|prod>`: modo inicial de pasarela (default: `sandbox`).
- `--db-path`, `--key-dir`: rutas de ledger y llaves.

Expone los 5 endpoints descritos en [HANDOFF_COMPANERO.md](HANDOFF_COMPANERO.md) (`/api/v1/pos/charge`, `/api/v1/pos/ledger`, `/api/v1/pos/sync`, `/api/v1/pos/audit`, `/api/v1/pos/health`).

### 8. `chaos` — Prueba determinista de resiliencia y caídas de red

```bash
.venv/bin/python -m core.cli chaos --tx-count 10 --drop-rate 0.4 --reject-rate 0.2 --seed 42
```

Opciones:
- `--tx-count <int>`: número de cobros offline a generar (default: `10`, `> 0`).
- `--drop-rate <float>`: probabilidad de corte transitorio por llamada (`0.0 <= drop_rate < 1.0`, default: `0.4`).
- `--reject-rate <float>`: proporción de rechazos bancarios simulados (`0.0 <= reject_rate <= 1.0`, default: `0.2`).
- `--seed <int>`: semilla determinista para reproducibilidad (default: `42`).
- `--db-path`, `--key-dir`: rutas personalizadas de ledger y llaves.

Verifica automáticamente que al final del lote existan **0 pendientes**, **0 duplicados**, hits reales de **idempotencia** e **integridad SHA-256 intacta** (`exit 1` si falla cualquier invariante).

### 9. `scripts/demo_offline.sh` — Demo automatizada en vivo

```bash
bash scripts/demo_offline.sh
```

Ejecuta en un directorio temporal seguro (`mktemp -d`, limpiado automáticamente al salir) los 5 pasos de demostración: inicialización Ed25519 + WAL, 3 cobros offline (uno con QR CoDi y TTL 300s y uno con rechazo simulado), auditoría SHA-256 + Ed25519 offline (`--key-dir`), sincronización FIFO idempotente (`2 SYNCED` + `1 REJECTED_BY_BANK`) y tabla final de estado y tiempos por paso.

## Cómo ejecutar las pruebas (`pytest`)

Desde la raíz del repositorio y usando el entorno virtual `.venv`:

```bash
.venv/bin/pytest -v
```
