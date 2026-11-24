#!/usr/bin/env bash
# SecuBank - lance la demonstration en une commande (Linux, macOS, WSL, Git Bash).
#   ./scripts/run_bankapp.sh                 -> http://localhost:8000
#   ./scripts/run_bankapp.sh --host 0.0.0.0  -> aussi accessible depuis un telephone du meme Wi-Fi
# Donnees de TEST uniquement.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VENV="${SECUBANK_VENV:-$ROOT/.venv}"

if [ ! -d "$VENV" ]; then
  echo "==> Creation de l'environnement Python ($VENV)"
  python3 -m venv "$VENV"
fi
if [ -f "$VENV/bin/activate" ]; then . "$VENV/bin/activate"; else . "$VENV/Scripts/activate"; fi

if ! python -c "import fastapi, lightgbm, duckdb, iso8583, ff3" 2>/dev/null; then
  echo "==> Installation des dependances Python"
  pip install -q -r requirements.txt
fi

if [ ! -f frontend/dist/index.html ]; then
  echo "==> Construction de l'interface (npm install + npm run build)"
  (cd frontend && npm install --no-audit --no-fund && npm run build)
fi

exec python -m bankapp "$@"
