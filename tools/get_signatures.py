"""Puts the latest published signature pack into sextant/data/sigs (for the CI and release builds)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sextant import signatures  # noqa: E402

signatures.download_pack(print, os.path.join(ROOT, "sextant", "data", "sigs"))
