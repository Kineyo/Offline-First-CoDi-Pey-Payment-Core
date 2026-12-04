# Documento de Relevo Técnico (`HANDOFF_COMPANERO.md`)

**Proyecto:** Offline-First CoDi/Pey Payment Core & DevTool CLI  
**Destinatario:** Integrante mayor de edad responsable de UI/Frontend, alta KYC en Pey, despliegue de `/cloud-gateway` y video demo (entrega **12 de diciembre**).

---

## 1. Qué está terminado al 100 % y verificado en `/core` vs qué depende de `/cloud-gateway`

### 1.1 Entregables 100 % terminados y verificados en `/core` y `/scripts`

El núcleo offline-first y el puente HTTP local para tu frontend ya están implementados, documentados y cubiertos por pruebas automatizadas:

| Componente | Archivo(s) | Capacidad verificada |
| :--- | :--- | :--- |
| **Criptografía Ed25519 y JSON Canónico** | `core/engine/crypto.py` | Generación de par de llaves por terminal (`.codi_keys/`), normalización monetaria con `Decimal`, `tx_id` UUIDv4, `nonce` de 128 bits, expiración ISO-8601 UTC, firma y verificación Ed25519. |
| **Ledger Inmutable SQLite WAL** | `core/engine/ledger.py` | Base SQLite con `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`, encadenamiento SHA-256 (`prev_hash \| tx_id \| nonce \| payload_json \| signature \| created_at`), bloqueo `BEGIN IMMEDIATE` + restricción `UNIQUE(nonce)` contra ataques *replay* (`ReplayAttackError`) y auditoría completa (`verify_chain_integrity()`). |
| **Cola Store-and-Forward FIFO Idempotente** | `core/sync/sync_worker.py` | Procesamiento estricto `seq ASC`, envío de `Idempotency-Key == tx_id`, corte inmediato (`break`) ante `GatewayNetworkError` con incremento de `retry_count` y *backoff* exponencial acotado. |
| **Simulador Sandbox Determinista** | `core/sync/sandbox_adapter.py` | `LocalSandboxPeyGateway`: modo offline, caída de red transitoria (`fail_next_n`), caché idempotente por `Idempotency-Key`, simulación de rechazo bancario (`40002` / `INSUFFICIENT_FUNDS`) y verificación HMAC-SHA256 de webhooks. |
| **QR CoDi / EMVCo Offline y TTL** | `core/pos/qr_codi.py` | Construcción de payload `CoDi-EMVCo-Offline-v1`, validación cruzada con el voucher firmado y ventana TTL (`CodiQRExpiredError`), renderizado compacto en consola con bloques Unicode y exportación TXT/JSON/PNG sin Pillow. |
| **POS Bridge HTTP Local (FastAPI)** | `core/pos/local_api.py` | Servidor local en `http://127.0.0.1:8080` con CORS abierto (`*`) listo para conectar cualquier frontend web/móvil sin tocar SQLite ni criptografía manualmente. |
| **DevTool CLI + Chaos CLI** | `core/cli.py` | Subcomandos `init`, `pay` (con `--offline`, `--qr`, `--ttl`, `--qr-out`, `--simulate-reject`), `sync`, `audit`, `status`, `prod-check`, `serve` y `chaos`. |
| **Script Demo Cronometrado** | `scripts/demo_offline.sh` | Flujo completo en `<5s` sobre `/tmp/codi_offline_demo` con medición de tiempos por fase. |
| **Suite de Pruebas Automatizadas** | `tests/test_offline_flow.py`, `tests/test_phase2_pos.py`, `tests/test_security_audit.py` | Pruebas E2E offline, anti-replay, detección de alteración SQL, reconexión FIFO idempotente, `prod-check`, webhook HMAC, QR/TTL, POS Bridge API, `chaos` y regresión Zero-Trust. |

### 1.2 Frontera estricta: qué depende exclusivamente de `/cloud-gateway` y del integrante mayor de edad

Por diseño y cumplimiento legal/técnico, `/core` **nunca** almacena llaves bancarias productivas ni realiza cobros SPEI reales sin pasar por `cloud-gateway/`:

- `cloud-gateway/production_adapter.py` ya implementa la validación estricta de entorno (`audit_environment`, `validate_environment`), verificación oficial Banxico de CLABE de 18 dígitos (`validate_clabe`) y firma HMAC-SHA256 de webhooks (`verify_webhook_signature`), pero `create_codi_charge()` y `get_payment_status()` lanzan `NotImplementedError` de manera explícita hasta que se conecten los endpoints productivos de Pey tras el alta KYC.
- `cloud-gateway/webhook_server.py` ya expone `GET /health` y `POST /webhooks/pey` con verificación HMAC-SHA256 y actualización atómica del `Ledger`, pero requiere desplegarse detrás de un servidor HTTPS público con certificado TLS válido y `WEBHOOK_SECRET` real.

---

## 2. Contrato completo del POS Bridge Local (`http://127.0.0.1:8080`)

Levanta el servidor local con:

```bash
.venv/bin/python -m core.cli serve --host 127.0.0.1 --port 8080 --mode sandbox
```

Documentación interactiva automática de FastAPI disponible mientras corre el servidor:
- Swagger UI: `http://127.0.0.1:8080/docs`
- OpenAPI JSON: `http://127.0.0.1:8080/openapi.json`

### Tabla resumen de endpoints

| Método y Ruta | Código Éxito | Propósito para el Frontend / POS |
| :--- | :--- | :--- |
| `POST /api/v1/pos/charge` | `201 Created` | Crea voucher firmado Ed25519, lo persiste en SQLite WAL (`PENDING_SYNC`), genera QR CoDi y opcionalmente sincroniza si `offline=false`. |
| `GET /api/v1/pos/ledger` | `200 OK` | Devuelve métricas agregadas + listado paginado de transacciones (filtrable por `status`). |
| `POST /api/v1/pos/sync` | `200 OK` | Dispara un ciclo FIFO de `SyncWorker` contra `sandbox` o `prod`. |
| `GET /api/v1/pos/audit` | `200 OK` | Ejecuta `verify_chain_integrity()` y reporta integridad SHA-256 + Ed25519 del ledger. |
| `GET /api/v1/pos/health` | `200 OK` | Reporta salud del motor local, modo activo y resultado detallado de `cloud_gateway` (`audit_environment()`). |

---

### 2.1 `POST /api/v1/pos/charge`

**Request JSON:**
```json
{
  "amount": 185.50,
  "concept": "Cafe Especialidad",
  "merchant_id": "MERCHANT_DEMO_001",
  "ttl_seconds": 300,
  "offline": true,
  "simulate_reject": false
}
```
- Campos requeridos: `amount` (`float > 0`, `<= 1_000_000`, finito; booleanos rechazados con `422`).
- Campos opcionales: `concept` (default `"Cobro CoDi Offline"`, 1–200 chars), `merchant_id` (default `MERCHANT_ID`, 1–64 chars), `ttl_seconds` (default `300`, `1 <= ttl_seconds <= 86400`), `offline` (default `true`), `simulate_reject` (default `false`).
- Nota: Si `offline=false` y el modo activo es `prod` sin credenciales válidas, el voucher **se guarda igualmente en `PENDING_SYNC`** y el endpoint responde `503 Service Unavailable` apuntando a `cloud-gateway/DEPLOY_CHECKLIST.md`.

**Response JSON (`201 Created`):**
```json
{
  "tx_id": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
  "status": "PENDING_SYNC",
  "amount": 185.5,
  "currency": "MXN",
  "merchant_id": "MERCHANT_DEMO_001",
  "concept": "Cafe Especialidad",
  "nonce": "9f3c7a1b2e4d8f0a1c2b3d4e5f6a7b8c",
  "signature": "3d8a...ed25519_hex...",
  "row_hash": "7b2e...sha256_hex...",
  "gateway_ref": null,
  "created_at": "2026-12-04T19:20:00Z",
  "synced_at": null,
  "expires_at": "2026-12-04T19:25:00Z",
  "transaction": {
    "seq": 1,
    "tx_id": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
    "status": "PENDING_SYNC",
    "amount": 185.5,
    "currency": "MXN",
    "merchant_id": "MERCHANT_DEMO_001",
    "concept": "Cafe Especialidad",
    "nonce": "9f3c7a1b2e4d8f0a1c2b3d4e5f6a7b8c",
    "signature": "3d8a...ed25519_hex...",
    "row_hash": "7b2e...sha256_hex...",
    "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
    "retry_count": 0,
    "gateway_ref": null,
    "last_error": null,
    "created_at": "2026-12-04T19:20:00Z",
    "synced_at": null,
    "expires_at": "2026-12-04T19:25:00Z"
  },
  "codi_qr_payload": {
    "standard": "CoDi-EMVCo-Offline-v1",
    "TYP": "20",
    "CRY": "MXN",
    "AMT": "185.50",
    "DEV": "MERCHANT_DEMO_001",
    "merchant_id": "MERCHANT_DEMO_001",
    "amount": 185.5,
    "currency": "MXN",
    "tx_id": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
    "reference": "CODI-A9C8E1D2",
    "concept": "Cafe Especialidad",
    "nonce": "9f3c7a1b2e4d8f0a1c2b3d4e5f6a7b8c",
    "timestamp": "2026-12-04T19:20:00Z",
    "expires_at": "2026-12-04T19:25:00Z",
    "signature": "3d8a...ed25519_hex...",
    "public_key": "ab12...ed25519_pub_hex..."
  },
  "codi_qr_string": "{\"AMT\":\"185.50\",\"CRY\":\"MXN\",...}",
  "codi_qr_ascii": "██████████████..."
}
```

**Ejemplo `curl`:**
```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/pos/charge \
  -H "Content-Type: application/json" \
  -d '{
    "amount": 185.50,
    "concept": "Cafe Especialidad",
    "ttl_seconds": 300,
    "offline": true,
    "simulate_reject": false
  }' | python3 -m json.tool
```

---

### 2.2 `GET /api/v1/pos/ledger`

**Query parameters:**
- `limit`: `int` (`1 <= limit <= 200`, default `20`)
- `offset`: `int` (`>= 0`, default `0`)
- `status`: `str | None` (opcional; valores válidos: `PENDING_SYNC`, `FAILED_RETRY`, `SYNCED`, `REJECTED_BY_BANK`; devuelve `400 Bad Request` si no es válido)

**Response JSON (`200 OK`):**
```json
{
  "metrics": {
    "pending_count": 1,
    "failed_retry_count": 0,
    "synced_count": 0,
    "rejected_count": 0,
    "total_count": 1,
    "pending_amount_mxn": 185.5,
    "synced_amount_mxn": 0.0,
    "rejected_amount_mxn": 0.0
  },
  "pagination": {
    "total": 1,
    "limit": 20,
    "offset": 0,
    "returned": 1
  },
  "items": [
    {
      "seq": 1,
      "tx_id": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
      "status": "PENDING_SYNC",
      "amount": 185.5,
      "currency": "MXN",
      "merchant_id": "MERCHANT_DEMO_001",
      "concept": "Cafe Especialidad",
      "nonce": "9f3c7a1b2e4d8f0a1c2b3d4e5f6a7b8c",
      "signature": "3d8a...ed25519_hex...",
      "row_hash": "7b2e...sha256_hex...",
      "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "retry_count": 0,
      "gateway_ref": null,
      "last_error": null,
      "created_at": "2026-12-04T19:20:00Z",
      "synced_at": null,
      "expires_at": "2026-12-04T19:25:00Z"
    }
  ]
}
```

**Ejemplo `curl`:**
```bash
curl -sS "http://127.0.0.1:8080/api/v1/pos/ledger?limit=20&offset=0" | python3 -m json.tool
```

---

### 2.3 `POST /api/v1/pos/sync`

**Request JSON (opcional):**
```json
{
  "mode": "sandbox"
}
```
- Si se omite el body o `mode` es `null`, usa el modo configurado al iniciar el servidor (`PEY_MODE`, por defecto `sandbox`).
- Si `mode` es `"prod"` y faltan credenciales o endpoints productivos, responde `503 Service Unavailable`.

**Response JSON (`200 OK`):**
```json
{
  "gateway": "LOCAL_SANDBOX",
  "gateway_reachable": true,
  "processed": 1,
  "synced": 1,
  "rejected": 0,
  "failed_retry": 0,
  "items": [
    {
      "tx_id": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
      "previous_status": "PENDING_SYNC",
      "new_status": "SYNCED",
      "idempotency_key": "a9c8e1d2-4b7f-4a12-9b1e-1234567890ab",
      "gateway_ref": "PEY-SBX-A9C8E1D2",
      "error": null
    }
  ]
}
```

**Ejemplo `curl`:**
```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/pos/sync \
  -H "Content-Type: application/json" \
  -d '{"mode": "sandbox"}' | python3 -m json.tool
```

---

### 2.4 `GET /api/v1/pos/audit`

**Response JSON (`200 OK`):**
```json
{
  "ok": true,
  "total_records": 1,
  "verified_records": 1,
  "head_hash": "7b2e...sha256_hex...",
  "issues": []
}
```
Si existiera manipulación en SQLite (hashes, firmas, estado ilegal o llave no autorizada frente a `terminal_ed25519.pub.pem`), `ok` será `false` y `issues` contendrá objetos `{"seq": <int|null>, "tx_id": <str|null>, "reason": "<detalle>"}`.

**Ejemplo `curl`:**
```bash
curl -sS http://127.0.0.1:8080/api/v1/pos/audit | python3 -m json.tool
```

---

### 2.5 `GET /api/v1/pos/health`

**Response JSON (`200 OK`):**
```json
{
  "status": "ok",
  "engine": "ready",
  "active_mode": "LOCAL_SANDBOX",
  "ledger_path": "ledger.db",
  "key_dir": ".codi_keys",
  "cloud_gateway": {
    "ready": false,
    "total_checks": 6,
    "passed_checks": 1,
    "missing": [
      "PEY_API_KEY",
      "PEY_SECRET",
      "CLABE_RECEPTORA",
      "WEBHOOK_SECRET",
      "WEBHOOK_PUBLIC_URL"
    ],
    "checks": [
      {
        "key": "PEY_API_KEY",
        "ok": false,
        "detail": "..."
      }
    ]
  }
}
```

**Ejemplo `curl`:**
```bash
curl -sS http://127.0.0.1:8080/api/v1/pos/health | python3 -m json.tool
```

---

## 3. Lista exacta de entregables pendientes exclusivos del compañero mayor de edad

Para completar la salida a producción y la entrega final del hackatón, quedan bajo tu responsabilidad exclusiva los siguientes puntos:

1. **Registro y KYC en Pey (`PEY_API_KEY` y `PEY_SECRET`):**
   - Completar el registro legal y verificación de identidad como persona mayor de edad en Pey.
   - Generar `PEY_API_KEY` (`>= 12` caracteres, sin placeholders) y `PEY_SECRET` (`>= 16` caracteres, sin placeholders) en `.env`.
2. **Vinculación de `CLABE_RECEPTORA` SPEI:**
   - Dar de alta una cuenta bancaria mexicana real de 18 dígitos válida ante Banxico y asignarla en `CLABE_RECEPTORA`.
3. **Configuración de `WEBHOOK_SECRET` y servidor HTTPS público de webhooks:**
   - Desplegar `cloud-gateway/webhook_server.py` detrás de un dominio público con TLS real (Caddy, Nginx o Cloudflare Tunnel).
   - Registrar `WEBHOOK_PUBLIC_URL` (`https://...`, sin `localhost` ni `127.0.0.1`) y `WEBHOOK_SECRET` (`>= 16` caracteres) en Pey y en `.env`.
4. **Wiring final de `cloud-gateway/production_adapter.py`:**
   - Reemplazar los `NotImplementedError` en `ProductionPeyGateway.create_codi_charge()` y `ProductionPeyGateway.get_payment_status()` con llamadas reales `httpx.Client(verify=True)` contra los endpoints productivos de Pey (siguiendo `cloud-gateway/DEPLOY_CHECKLIST.md`).
   - Confirmar que `.venv/bin/python -m core.cli prod-check` termina con código de salida `0`.
5. **UI Web / Móvil conectada al POS Bridge Local:**
   - Construir la interfaz de punto de venta consumiendo los 5 endpoints de `http://127.0.0.1:8080/api/v1/pos/*` (renderizando `codi_qr_string` como QR en pantalla y mostrando métricas del ledger y auditoría).
6. **Video Demo para el 12 de diciembre:**
   - Grabar y entregar el video demostración del proyecto para el **12 de diciembre** mostrando cobro offline con QR CoDi, verificación de integridad (`audit`), reconexión FIFO (`sync` o `scripts/demo_offline.sh`) y la integración UI / pasarela.
