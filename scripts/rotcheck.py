#!/usr/bin/env python3
"""Thin CLI wrapper: python3 scripts/rotcheck.py [args] == python3 -m rotcheck"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rotcheck.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
