#!/usr/bin/env python3
"""
install.py — Legacy Compatibility Entry Point
=============================================
Delegates to secure_commit.installer so running `python install.py` from a
cloned repository behaves identically to `secure-commit install`.
"""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parent / "src"
if _SRC_ROOT.exists() and str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from secure_commit.installer import main

if __name__ == "__main__":
    sys.exit(main())
