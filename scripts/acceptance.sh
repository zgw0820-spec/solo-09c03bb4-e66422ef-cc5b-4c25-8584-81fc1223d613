#!/usr/bin/env bash
# Full local acceptance: regenerate/self-check samples, run unit tests, then
# boot the HTTP service in a subprocess and run the end-to-end acceptance.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

echo "==> regenerating sample corpus (with built-in validator self-check)"
python3 -m btfplatform.samplegen --out "$ROOT/samples"
python3 -m btfplatform.bpfsample --out "$ROOT/samples/bpf"

echo "==> unit tests"
python3 -m unittest discover -s tests -p 'test_*.py' -v

echo "==> end-to-end acceptance (spawns its own server)"
python3 scripts/acceptance.py
