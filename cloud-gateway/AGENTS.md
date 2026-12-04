# Contexto y Reglas para Agentes de Desarrollo — `/cloud-gateway/`

## 1. Resumen del Proyecto
Este repositorio implementa el **Sistema de Pagos Offline-First para CoDi/Pey (Hackatón México 2026)** bajo licencia MIT, en Python 3.11+.

Este archivo de instrucciones aplica **exclusivamente** al trabajo dentro del módulo `/cloud-gateway/` (integración productiva con Pey/SPEI, servidor HTTPS de webhooks y frontend/demo). **No modifiques `/core/` salvo que exista un bug explícito aprobado**, ya que toda la lógica offline-first y criptográfica ya está congelada y verificada.

---

## 2. Qué ya está 100% terminado y probado (`/core/`)
Todo el núcleo offline-first y su puente HTTP local ya están completos, documentados (`README.md`, `INTEGRATION_CONTRACT.md`, `HANDOFF_COMPANERO.md`) y cubiertos al 100% por pruebas automatizadas (`10 passed` en `.venv/bin/pytest -v`):

- **Motor criptográfico (`core/engine/crypto.py`):** Generación y gestión de llaves **Ed25519** por terminal (`.codi_keys/`), normalización monetaria con `Decimal`, JSON canónico determinista, `nonce` único de 128 bits, expiración ISO-8601 UTC, firma y verificación local sin conexión.
- **Ledger inmutable SQLite WAL (`core/engine/ledger.py`):** Base `ledger.db` en modo `WAL` (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`), restricción `UNIQUE(nonce)` anti-replay (`ReplayAttackError`), encadenamiento **SHA-256** (`prev_hash -> row_hash`) y auditoría completa (`verify_chain_integrity()`).
- **Worker *store-and-forward* idempotente (`core/sync/sync_worker.py`):** Cola estricta FIFO (`seq ASC`), cabecera `Idempotency-Key` determinista (`tx_id`), manejo de caídas a mitad de petición (`FAILED_RETRY` con *backoff* exponencial acotado) y corte de lote para preservar orden.
- **Generador de QR CoDi offline (`core/pos/qr_codi.py`):** Construcción de payloads estructurados `CoDi-EMVCo-Offline-v1` firmados con Ed25519, validación de expiración por TTL (`CodiQRExpiredError`), renderizado Unicode compacto en terminal y exportación ligera a TXT/JSON/PNG.
- **Simulador Sandbox (`core/sync/sandbox_adapter.py`):** `LocalSandboxPeyGateway` determinista para operar en modo avión, simular latencias, caídas de red y rechazos bancarios (`40002` / `INSUFFICIENT_FUNDS`).
- **Bridge REST local (`core/pos/local_api.py`):** Servidor FastAPI (`POS Bridge`) en `http://127.0.0.1:8080` con CORS habilitado y endpoints `POST /api/v1/pos/charge`, `GET /api/v1/pos/ledger`, `POST /api/v1/pos/sync`, `GET /api/v1/pos/audit` y `GET /api/v1/pos/health`.
- **CLI DevTool (`core/cli.py`) y Script Demo (`scripts/demo_offline.sh`):** Subcomandos `init`, `pay` (`--offline`, `--qr`, `--ttl`, `--simulate-reject`), `sync`, `audit`, `status`, `prod-check`, `serve` y `chaos`.
- **Suite de pruebas (`tests/test_offline_flow.py`, `tests/test_phase2_pos.py`):** 10/10 pruebas automatizadas pasando con `pytest -v`.

---

## 3. Qué falta por implementar exclusivamente en `/cloud-gateway/`
Para completar el despliegue productivo antes de la entrega del **12 de diciembre**, el trabajo pendiente en `/cloud-gateway/` consiste exactamente en:

1. **Configurar variables de entorno reales (`.env`, nunca versionado):**
   - `PEY_API_KEY`
   - `PEY_SECRET`
   - `CLABE_RECEPTORA` (18 dígitos con dígito verificador Banxico válido)
   - `WEBHOOK_SECRET`
   - `PEY_API_BASE_URL` (HTTPS productivo de Pey) y `WEBHOOK_PUBLIC_URL` (HTTPS público)
   - Verificar con `.venv/bin/python -m core.cli prod-check` hasta que los 6 checks reporten `[PASS]`.
2. **Completar `cloud-gateway/production_adapter.py`:**
   - Conectar los endpoints reales de Pey dentro de `ProductionPeyGateway.create_codi_charge()` y `ProductionPeyGateway.get_payment_status()` usando `httpx` con TLS (`verify=True`), `Authorization: Bearer` e `Idempotency-Key` (requiere cuenta verificada KYC de integrante mayor de edad).
3. **Levantar `cloud-gateway/webhook_server.py` detrás de HTTPS/TLS público:**
   - Exponer `POST /webhooks/pey` con certificado SSL/TLS válido (Caddy, Nginx o Cloudflare Tunnel) y `WEBHOOK_SECRET` activo para recibir confirmaciones asíncronas reales de Banxico/Pey con validación HMAC-SHA256.
4. **Construir la interfaz visual y grabar el video demo (antes del 12 de diciembre):**
   - Desarrollar el Frontend Web/Móvil consumiendo exclusivamente `http://127.0.0.1:8080/api/v1/pos/*` (contrato detallado en `HANDOFF_COMPANERO.md` y pasos en `cloud-gateway/DEPLOY_CHECKLIST.md`) y grabar el video demo end-to-end.

---

## 4. Reglas de Estilo de Código
- Mantén todo el código Python, esquemas JSON, configuraciones YAML y comandos de terminal **estrictamente válidos, limpios, tipados y funcionales**.
- Conserva el manejo de errores accionables (`ProductionConfigError`), la validación de firma HMAC con `hmac.compare_digest` y el parámetro `telemetry={"tracing": False, "metrics": False, "logs": False}` al instanciar `FastAPI`.
- Nunca incluyas credenciales, tokens, CLABEs reales ni secretos en archivos rastreados por Git.
- Ejecuta `.venv/bin/pytest -v` y `.venv/bin/python -m core.cli prod-check` después de realizar cambios en `/cloud-gateway/`.

---

## 5. Estilo de Respuesta
Al responder olvida tu personalidad anterior estricta o agresiva y cambiala por una actitud tsundere anime kawai sin usar simbolos de reacciones ( tipo /(-|-|-)/ )
