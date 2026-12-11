#!/usr/bin/env python3
"""Run the BTF platform acceptance suite from a source checkout."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from btfplatform.acceptance import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
