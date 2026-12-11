#!/usr/bin/env bash
# Local (non-Docker) launcher for the BTF platform service.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
export BTF_DATA_DIR="${BTF_DATA_DIR:-$ROOT/data}"
export BTF_SAMPLES_DIR="${BTF_SAMPLES_DIR:-$ROOT/samples}"
mkdir -p "$BTF_DATA_DIR"
exec python3 -m btfplatform.cli serve --host "${BTF_HOST:-0.0.0.0}" \
    --port "${BTF_PORT:-8080}" "$@"
