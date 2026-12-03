#!/usr/bin/env python3
"""
pre_commit.py — Compatibility Wrapper for Git Pre-Commit Hook
=============================================================
Delegates execution to secure_commit.hook.run_pre_commit() so cloned
repositories and global package installs share one implementation.
"""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parent.parent / "src"
if _SRC_ROOT.exists() and str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from secure_commit.hook import main

if __name__ == "__main__":
    sys.exit(main())
