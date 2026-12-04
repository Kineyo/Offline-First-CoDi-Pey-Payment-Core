# Contrato de Integración y Auditoría (`INTEGRATION_CONTRACT.md`)

Este documento define los tres pilares técnicos de integridad del núcleo **Offline-First CoDi/Pey Payment Core**, las variables de entorno exigidas para operar en producción y la división explícita de responsabilidades entre el núcleo `/core` y el despliegue productivo `/cloud-gateway`.

---

## 1. Los tres pilares de auditoría y confiabilidad

### Pilar 1: Autenticidad, Anti-Replay y Encadenamiento SHA-256 WAL

1. **Firma digital Ed25519 por terminal (`core/engine/crypto.py`):**
   - Cada terminal genera su par de llaves en `.codi_keys/` (`terminal_ed25519.pem` con permisos `0o600` y `terminal_ed25519.pub.pem` con `0o644`).
   - Todo voucher se serializa en JSON canónico (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) antes de firmarse.
   - Cualquier alteración en `amount`, `currency`, `merchant_id`, `concept`, `nonce`, `tx_id` o `expires_at` invalida inmediatamente la firma (`VoucherSignatureError`).
2. **Protección Anti-Replay mediante `nonce` único (`core/engine/ledger.py`):**
   - Cada voucher incluye un `nonce` aleatorio criptográfico URL-safe (`secrets.token_urlsafe(16)`) y la columna `transactions.nonce` posee restricción `UNIQUE`.
   - La inserción ocurre dentro de una transacción `BEGIN IMMEDIATE`; si se intenta reinyectar un `nonce` existente, el ledger lanza `ReplayAttackError` sin modificar el conteo de filas.
3. **Encadenamiento SHA-256 sobre SQLite WAL:**
   - La base de datos se inicializa con `PRAGMA journal_mode=WAL;` y `PRAGMA synchronous=FULL;`.
   - Cada registro enlaza el hash del registro previo (`GENESIS_HASH = "0" * 64` para el primero) mediante:
     ```text
     row_hash = SHA256(f"{prev_hash}|{tx_id}|{nonce}|{payload_json}|{signature}|{created_at}")
     ```
   - Las actualizaciones de estado posteriores (`update_status`) **nunca** modifican columnas hasheadas (`id`, `nonce`, `payload_json`, `signature`, `prev_hash`, `row_hash`, `created_at`) y prohíben revertir un registro `SYNCED` a `PENDING_SYNC` o `FAILED_RETRY`.
   - `verify_chain_integrity()` (y el comando CLI `audit`) valida secuencialmente (`seq ASC`) la cadena de hashes, la correspondencia de `tx_id`/`nonce` con el JSON y la firma Ed25519 histórica.

### Pilar 2: Cola Store-and-Forward FIFO con `Idempotency-Key` y Backoff

1. **Orden FIFO estricto:**
   - `SyncWorker.sync_once()` (`core/sync/sync_worker.py`) consulta únicamente `PENDING_SYNC` y `FAILED_RETRY` ordenados por `seq ASC`.
2. **Idempotencia garantizada:**
   - Toda petición `create_codi_charge(tx.payload, idempotency_key=tx.id)` envía `Idempotency-Key = tx_id`. Si una respuesta se pierde por corte de red y el mismo `tx_id` se reenvía tras reconectar, la pasarela retorna el resultado original sin duplicar el cobro.
3. **Resiliencia con parada ordenada y backoff exponencial:**
   - Si la pasarela no es alcanzable (`is_reachable() == False`), el worker retorna sin alterar estados.
   - Si ocurre `GatewayNetworkError` en medio de un lote, la transacción actual pasa a `FAILED_RETRY` incrementando `retry_count`, se aplica un *backoff* exponencial acotado (`min(max_backoff, base_backoff * (2 ** retry_count))`) y el ciclo **se detiene (`break`)** de inmediato para preservar estrictamente el orden FIFO de los cobros posteriores.
   - Respuestas definitivas del banco actualizan atómicamente el ledger a `SYNCED` o `REJECTED_BY_BANK` registrando `gateway_ref` y `synced_at` UTC.

### Pilar 3: Contrato estricto de `/cloud-gateway` y `prod-check`

1. **Interfaz única `PeyGateway` (`core/sync/gateway_interface.py`):**
   - Tanto `LocalSandboxPeyGateway` como `ProductionPeyGateway` implementan `is_reachable()`, `create_codi_charge()`, `get_payment_status()` y `verify_webhook_signature()`.
   - `core/` carga `cloud-gateway/production_adapter.py` dinámicamente mediante `load_production_gateway_module()`, manteniendo el aislamiento entre código offline y adaptador productivo.
2. **Validación estricta previa a producción (`prod-check`):**
   - `audit_environment()` y `validate_environment()` validan sintaxis, longitud mínima, ausencia de *placeholders* (`changeme`, `your_`, `placeholder`, `sandbox_`, `test_`, `xxx`), URLs `https://` públicas (prohibiendo `localhost`, `127.0.0.1`, credenciales en URL e IPs privadas/link-local/reservadas) y el dígito verificador oficial SPEI/Banxico de 18 dígitos para `CLABE_RECEPTORA` (pesos cíclicos `[3, 7, 1]`, módulo 10, rechazando dígitos repetidos como `000000000000000000`).
   - Cualquier incumplimiento impide instanciar `ProductionPeyGateway` (`ProductionConfigError`) y provoca salida controlada con código `1` en `python -m core.cli prod-check`.
3. **Receptor autenticado de Webhooks (`cloud-gateway/webhook_server.py`):**
   - Expone `GET /health` y `POST /webhooks/pey`.
   - Verifica la cabecera `X-Pey-Signature` sobre los bytes crudos del request usando HMAC-SHA256 con `WEBHOOK_SECRET` y comparación en tiempo constante (`hmac.compare_digest`), respondiendo `503` si falta configurar el secreto, `401` si la firma es inválida, `400` si el evento es desconocido y `404` si `tx_id` no existe en el ledger.
   - Eventos soportados: `codi.payment.succeeded` -> `SYNCED` y `codi.payment.rejected` -> `REJECTED_BY_BANK`.

---

## 2. Variables de entorno exactas

### Variables obligatorias para producción (`prod-check` y `/cloud-gateway`)

| Variable | Requisito estricto | Descripción |
| :--- | :--- | :--- |
| `PEY_API_KEY` | Presente, longitud `>= 12` caracteres, sin placeholders (`changeme`, `your_`, `placeholder`, `sandbox_`, `test_`, `xxx`). | Llave de API productiva emitida por Pey tras completar KYC. |
| `PEY_SECRET` | Presente, longitud `>= 16` caracteres, sin placeholders. | Secreto de API de la cuenta productiva en Pey. |
| `CLABE_RECEPTORA` | Exactamente 18 dígitos numéricos con dígito verificador SPEI/Banxico válido (pesos `[3, 7, 1]`, módulo 10). | Cuenta CLABE receptora de los cobros CoDi/SPEI. |
| `WEBHOOK_SECRET` | Presente, longitud `>= 16` caracteres, sin placeholders. | Secreto compartido para validar firmas HMAC-SHA256 (`X-Pey-Signature`) en `/webhooks/pey`. |
| `PEY_API_BASE_URL` | URL que inicia con `https://` y **no** apunta a `localhost` ni `127.0.0.1`. | URL base productiva de Pey (ej. `https://api.pey.mx`). |
| `WEBHOOK_PUBLIC_URL` | URL que inicia con `https://` y **no** apunta a `localhost` ni `127.0.0.1`. | URL pública HTTPS donde Pey enviará notificaciones `POST /webhooks/pey`. |

### Variables operativas locales (`.env.example`)

| Variable | Valor por defecto | Propósito |
| :--- | :--- | :--- |
| `PEY_MODE` | `sandbox` | Modo de operación por defecto (`sandbox` o `prod`). |
| `CODI_DB_PATH` | `ledger.db` | Ruta del archivo SQLite WAL del ledger local. |
| `CODI_KEY_DIR` | `.codi_keys` | Directorio donde se almacenan las llaves Ed25519 del terminal. |
| `MERCHANT_ID` | `MERCHANT_DEMO_001` | Identificador del comercio incluido en los vouchers emitidos. |

---

## 3. Responsabilidades legales y técnicas ineludibles (Integrante mayor de edad)

El núcleo `/core` entrega la arquitectura criptográfica, almacenamiento WAL, cola FIFO y pruebas automatizadas listas para operar. Sin embargo, la activación real de cobros CoDi/SPEI en producción requiere trámites legales y despliegue de infraestructura pública que corresponden exclusivamente al **integrante mayor de edad** responsable de `/cloud-gateway`:

| Área | Responsabilidad ineludible | Artefactos / Evidencia asociada | Estado respecto a `/core` |
| :--- | :--- | :--- | :--- |
| **1. Registro y KYC en Pey** | Crear la cuenta productiva a nombre de persona física/moral mayor de edad, completar verificación de identidad/KYC y obtener `PEY_API_KEY` y `PEY_SECRET` reales. | Credenciales productivas en `.env` (nunca versionadas en Git). | Fuera de `/core`; validado por `prod-check`. |
| **2. Vinculación de CLABE SPEI** | Vincular una cuenta bancaria mexicana real con su `CLABE_RECEPTORA` de 18 dígitos habilitada para liquidación SPEI/CoDi. | `CLABE_RECEPTORA` válida en `.env` (verificada con algoritmo Banxico). | Fuera de `/core`; validado por `validate_clabe`. |
| **3. Servidor HTTPS público y Webhooks reales** | Desplegar `cloud-gateway/webhook_server.py` detrás de TLS real (Caddy, Nginx o Cloudflare Tunnel), registrar `WEBHOOK_PUBLIC_URL` + `WEBHOOK_SECRET` en Pey y completar las llamadas reales `httpx.Client(verify=True)` en `cloud-gateway/production_adapter.py` (reemplazando los `NotImplementedError`). | `cloud-gateway/production_adapter.py`, `cloud-gateway/webhook_server.py`, `cloud-gateway/DEPLOY_CHECKLIST.md` y `prod-check` en verde. | Contrato y verificación listos; ejecución HTTP real pendiente de KYC. |
| **4. Frontend / UI** | Construir o conectar la interfaz gráfica / punto de venta para mostrar códigos QR CoDi y estados de cobro al usuario final. | Interfaz cliente consumiendo el ledger/CLI o servicio gateway. | Fuera del alcance de `/core` CLI. |
| **5. Video Demo (12 de diciembre)** | Grabar y entregar el video demostración end-to-end para el **12 de diciembre**, cubriendo flujo offline, detección de alteración, sincronización FIFO y/o pasarela desplegada. | Video demo oficial del equipo para el hackatón. | Apoyado por la suite `tests/test_offline_flow.py` y el DevTool CLI. |
