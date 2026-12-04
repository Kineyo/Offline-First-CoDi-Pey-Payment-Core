# Checklist de Despliegue Productivo (`/cloud-gateway`)

Esta guía describe los pasos obligatorios que debe ejecutar el **integrante mayor de edad** responsable de dar de alta las cuentas productivas, desplegar el servidor HTTPS público y conectar el adaptador real de Pey/CoDi.

> [!IMPORTANT]
> El núcleo `/core` opera **100% offline-first** con firmas Ed25519 y SQLite WAL encadenado por SHA-256. Nunca almacenes llaves privadas de producción ni secretos de Pey dentro de `/core` ni en el repositorio Git.

---

## 1. Registro y Alta KYC en Pey (Cuenta Productiva)

1. Crear la cuenta de comercio en el portal productivo de **Pey** a nombre del representante mayor de edad.
2. Completar el proceso de verificación **KYC / KYB** (identificación oficial, comprobante de domicilio, constancia fiscal / RFC y datos del comercio).
3. Una vez aprobada la cuenta productiva, generar y resguardar en un gestor de secretos:
   - `PEY_API_KEY` (mínimo 12 caracteres, sin prefijos `sandbox_` ni `test_`).
   - `PEY_SECRET` (mínimo 16 caracteres).
   - Confirmar la URL base productiva oficial `PEY_API_BASE_URL` (por ejemplo, `https://api.pey.mx`).

---

## 2. Vinculación de `CLABE_RECEPTORA` SPEI (18 dígitos)

1. Vincular en Pey una cuenta bancaria mexicana a nombre del titular verificado para recibir liquidaciones CoDi/SPEI.
2. Copiar la **CLABE interbancaria de 18 dígitos** (`CLABE_RECEPTORA`).
3. Verificar que cumple con los 18 dígitos numéricos y el **dígito verificador oficial SPEI/Banxico** (pesos cíclicos `[3, 7, 1]`, módulo 10). `cloud-gateway/production_adapter.py` (`validate_clabe`) valida este dígito automáticamente.

---

## 3. Configuración de `.env` y Validación Automática

1. Copiar `.env.example` a `.env` en la raíz del proyecto (el archivo `.env` está en `.gitignore` y nunca debe subirse a Git):
   ```bash
   cp .env.example .env
   ```
2. Rellenar las 6 variables productivas obligatorias (sin valores de prueba como `changeme`, `your_`, `placeholder`, `sandbox_`, `test_` o `xxx`):
   ```env
   PEY_MODE=prod
   PEY_API_KEY=<tu_api_key_productiva>
   PEY_SECRET=<tu_secret_productivo>
   CLABE_RECEPTORA=<18_digitos_banxico_validos>
   WEBHOOK_SECRET=<secreto_aleatorio_min_16_chars>
   PEY_API_BASE_URL=https://api.pey.mx
   WEBHOOK_PUBLIC_URL=https://pagos.tu-dominio.mx/webhooks/pey
   ```
   Puedes generar un `WEBHOOK_SECRET` seguro con:
   ```bash
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Ejecutar el validador automático antes de intentar cualquier cobro productivo:
   ```bash
   .venv/bin/python -m core.cli prod-check
   ```
   Todos los checks deben aparecer en `[PASS]` y el comando debe salir con código `0`.

---

## 4. Despliegue de `webhook_server.py` detrás de HTTPS/TLS Real

El receptor `cloud-gateway/webhook_server.py` expone:
- `GET /health` -> verifica salud del servicio.
- `POST /webhooks/pey` -> valida `X-Pey-Signature` (HMAC-SHA256 sobre los bytes crudos del body), procesa `codi.payment.succeeded` (`SYNCED`) y `codi.payment.rejected` (`REJECTED_BY_BANK`), y actualiza el `Ledger` SQLite de forma atómica.

### Levantar el servidor FastAPI localmente
Como la carpeta `cloud-gateway` contiene un guion, arranca `uvicorn` indicando `--app-dir cloud-gateway`:
```bash
.venv/bin/uvicorn --app-dir cloud-gateway webhook_server:app --host 127.0.0.1 --port 8000
```

### Exponerlo con TLS/HTTPS real (no `localhost` ni `127.0.0.1`)
Elige una de estas opciones para terminar TLS delante del puerto `8000`:
- **Caddy** (certificado Let's Encrypt automático):
  ```caddyfile
  pagos.tu-dominio.mx {
      reverse_proxy 127.0.0.1:8000
  }
  ```
- **Nginx + Certbot**: `proxy_pass http://127.0.0.1:8000;` preservando cabeceras (`X-Pey-Signature`).
- **Cloudflare Tunnel**: `cloudflared tunnel --url http://127.0.0.1:8000` apuntando a un subdominio HTTPS propio.

Luego:
1. Comprobar `curl https://pagos.tu-dominio.mx/health`.
2. Registrar `WEBHOOK_PUBLIC_URL` (`https://pagos.tu-dominio.mx/webhooks/pey`) y el mismo `WEBHOOK_SECRET` en el panel de desarrolladores de Pey.

---

## 5. Conectar Endpoints Productivos en `cloud-gateway/production_adapter.py`

Con la documentación oficial de la API productiva de Pey entregada tras el KYC:
1. Abrir `cloud-gateway/production_adapter.py`.
2. En `ProductionPeyGateway.create_codi_charge`:
   - Reemplazar el `raise NotImplementedError(...)` por la llamada real usando `httpx.Client(timeout=self.timeout_seconds, verify=True)` enviando `headers` (`Authorization`, `Idempotency-Key`, `Content-Type`) y `payload` (con `clabe_receptora`).
   - Mapear la respuesta de Pey a `ChargeResult` (`tx_id`, `status`, `gateway_ref`, `codi_qr_payload`, `bank_code`, `idempotency_key`, `reason`, `raw_response`).
   - Convertir errores de red/timeout a `GatewayNetworkError` para que `SyncWorker` conserve el orden FIFO y reintente con backoff.
3. En `ProductionPeyGateway.get_payment_status`:
   - Reemplazar el `raise NotImplementedError(...)` por la consulta `GET` autenticada con `httpx.Client(verify=True)` y devolver `ChargeResult`.
4. Verificar que `verify_webhook_signature` coincide con el formato de firma enviado por Pey en `X-Pey-Signature`.

---

## 6. Checklist Final: UI/Frontend y Video Demo (12 de diciembre)

- [ ] **Validación de entorno**: `.venv/bin/python -m core.cli prod-check` en verde (`exit code 0`).
- [ ] **Pruebas automatizadas**: `.venv/bin/pytest -v` pasando al 100% sin advertencias críticas.
- [ ] **Prueba end-to-end en modo avión**:
  - [ ] Emitir cobros con `--offline` y verificar estado `PENDING_SYNC`.
  - [ ] Verificar integridad criptográfica con `audit`.
  - [ ] Reconectar internet y vaciar cola FIFO con `sync --mode prod` (o `sandbox` para respaldo de demo).
  - [ ] Confirmar recepción de webhook real (`POST /webhooks/pey` -> HTTP 200) y transición a `SYNCED`.
- [ ] **UI / Frontend**:
  - [ ] Mostrar QR CoDi generado (`codi_qr_payload`) y estado en tiempo real (`PENDING_SYNC` -> `SYNCED` / `REJECTED_BY_BANK`).
  - [ ] Indicador visual claro de modo offline / reconexión automática.
- [ ] **Video Demo (fecha límite: 12 de diciembre)**:
  - [ ] Grabar flujo completo: corte de red -> 5 cobros offline -> intento de replay/tamper bloqueado -> reconexión -> sincronización FIFO + webhook HTTPS real.
  - [ ] Confirmar que no aparezcan secretos reales (`PEY_API_KEY`, `PEY_SECRET`, `WEBHOOK_SECRET`) en pantalla durante la grabación.
