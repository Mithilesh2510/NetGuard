from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def vulnerable():
    return (SAMPLES / "cisco_vulnerable.cfg").read_text()


@pytest.fixture
def hardened():
    return (SAMPLES / "cisco_hardened.cfg").read_text()
