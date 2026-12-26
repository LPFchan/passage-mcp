#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
    BIN="$ROOT/.venv/bin"
    RUFF="$BIN/ruff"
    PYRIGHT="$BIN/pyright"
    PYTHON="$BIN/python"
else
    RUFF="ruff"
    PYRIGHT="pyright"
    PYTHON="python3"
fi

"$RUFF" check src tests
"$PYRIGHT"
"$PYTHON" -m pytest -q
