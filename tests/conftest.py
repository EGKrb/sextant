import os
import shutil
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
SAMPLES = os.path.join(ROOT, "tests", "samples")


@pytest.fixture
def sample(tmp_path):
    """a copy of a sample binary in a temporary folder (its project file lands there too)"""
    def copy(name):
        dst = tmp_path / name
        shutil.copy(os.path.join(SAMPLES, name), dst)
        return str(dst)
    return copy


def samples():
    return sorted(f for f in os.listdir(SAMPLES) if f.startswith("sample-") and not f.endswith(".sxdb"))
