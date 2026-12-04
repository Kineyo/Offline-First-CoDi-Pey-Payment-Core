#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_BIN="python3"
fi

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/codi_offline_demo.XXXXXX")"
trap 'rm -rf "${DEMO_DIR}"' EXIT

export CODI_DB_PATH="${DEMO_DIR}/ledger.db"
export CODI_KEY_DIR="${DEMO_DIR}/keys"
export PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

now_ms() {
  "${PYTHON_BIN}" -c "import time; print(time.monotonic_ns() // 1_000_000)"
}

format_duration() {
  local ms="$1"
  LC_NUMERIC=C awk -v ms="${ms}" 'BEGIN { printf "%d ms (%.2f s)", ms, ms / 1000.0 }'
}

banner() {
  local title="$1"
  echo ""
  echo "======================================================================"
  echo "  ${title}"
  echo "======================================================================"
}

banner "DEMO OFFLINE-FIRST CoDi / PEY CORE (<60s)"
echo "Repositorio : ${REPO_ROOT}"
echo "Python      : ${PYTHON_BIN}"
echo "Ledger SQLite: ${CODI_DB_PATH}"
echo "Llaves Ed25519: ${CODI_KEY_DIR}"

TOTAL_START_MS="$(now_ms)"

# Paso 1: Inicialización de identidad Ed25519 y Ledger WAL
banner "Paso 1: Inicialización de identidad Ed25519 y Ledger WAL"
STEP1_START_MS="$(now_ms)"
"${PYTHON_BIN}" -m core.cli init
STEP1_END_MS="$(now_ms)"
STEP1_MS=$((STEP1_END_MS - STEP1_START_MS))

# Paso 2: 3 Cobros en Modo Avión (Offline-First)
banner "Paso 2: 3 Cobros en Modo Avión (Offline-First)"
STEP2_START_MS="$(now_ms)"

echo "[2.1] Cobro 1: \$185.50 MXN — Cafe Especialidad (con QR CoDi y TTL 300s)"
"${PYTHON_BIN}" -m core.cli pay --amount 185.50 --offline --qr --ttl 300 --qr-out "${DEMO_DIR}/last_codi_qr.txt" --concept "Cafe Especialidad"

echo ""
echo "[2.2] Cobro 2: \$420.00 MXN — Consulta Medica (offline)"
"${PYTHON_BIN}" -m core.cli pay --amount 420.00 --offline --concept "Consulta Medica"

echo ""
echo "[2.3] Cobro 3: \$95.00 MXN — Recarga Saldo (simulará rechazo bancario al reconectar)"
"${PYTHON_BIN}" -m core.cli pay --amount 95.00 --offline --simulate-reject --concept "Recarga Saldo"

STEP2_END_MS="$(now_ms)"
STEP2_MS=$((STEP2_END_MS - STEP2_START_MS))

# Paso 3: Auditoría Criptográfica Offline
banner "Paso 3: Auditoría Criptográfica Offline (SHA-256 + Ed25519 sin conexión)"
STEP3_START_MS="$(now_ms)"
"${PYTHON_BIN}" -m core.cli audit --key-dir "${CODI_KEY_DIR}"
STEP3_END_MS="$(now_ms)"
STEP3_MS=$((STEP3_END_MS - STEP3_START_MS))

# Paso 4: Reconexión y Vaciamiento FIFO Idempotente
banner "Paso 4: Reconexión y Vaciamiento FIFO Idempotente (2 SYNCED + 1 REJECTED_BY_BANK)"
STEP4_START_MS="$(now_ms)"
"${PYTHON_BIN}" -m core.cli sync
STEP4_END_MS="$(now_ms)"
STEP4_MS=$((STEP4_END_MS - STEP4_START_MS))

# Paso 5: Estado Final del Ledger y Resumen de Tiempos
banner "Paso 5: Estado Final del Ledger y Resumen de Tiempos"
STEP5_START_MS="$(now_ms)"
"${PYTHON_BIN}" -m core.cli status
STEP5_END_MS="$(now_ms)"
STEP5_MS=$((STEP5_END_MS - STEP5_START_MS))

TOTAL_END_MS="$(now_ms)"
TOTAL_MS=$((TOTAL_END_MS - TOTAL_START_MS))

echo ""
echo "----------------------------------------------------------------------"
echo "  RESUMEN DE TIEMPOS DE EJECUCIÓN"
echo "----------------------------------------------------------------------"
printf "  %-46s %s\n" "Paso 1 (Init Ed25519 + SQLite WAL):" "$(format_duration "${STEP1_MS}")"
printf "  %-46s %s\n" "Paso 2 (3 Cobros Offline + QR CoDi):" "$(format_duration "${STEP2_MS}")"
printf "  %-46s %s\n" "Paso 3 (Auditoría SHA-256 + Ed25519):" "$(format_duration "${STEP3_MS}")"
printf "  %-46s %s\n" "Paso 4 (Sync FIFO Idempotente):" "$(format_duration "${STEP4_MS}")"
printf "  %-46s %s\n" "Paso 5 (Estado Final del Ledger):" "$(format_duration "${STEP5_MS}")"
echo "----------------------------------------------------------------------"
printf "  %-46s %s\n" "TIEMPO TOTAL DE DEMO:" "$(format_duration "${TOTAL_MS}")"
echo "======================================================================"
