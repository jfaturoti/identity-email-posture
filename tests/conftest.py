import copy
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


@pytest.fixture
def ident_data():
    return copy.deepcopy(json.loads((EX / "identity.json").read_text()))


@pytest.fixture
def zone():
    return copy.deepcopy(json.loads((EX / "dns-zone.json").read_text()))


def checks(findings) -> set[str]:
    return {f.check for f in findings}


def by(findings, check):
    return [f for f in findings if f.check == check]
