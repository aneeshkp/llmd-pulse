from __future__ import annotations

from pathlib import Path

import pytest

from llmd_pulse.agent import InvestigationAgent, assert_clean
from llmd_pulse.offline.loader import load_archive

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
SAMPLES = ROOT / "samples"


def fixture_path(name: str) -> Path:
    return next((FIXTURES / name).iterdir())


def investigate(name: str):
    """Load a fixture archive, run the agent, and fail on any trace violation."""
    state = load_archive(fixture_path(name))
    incidents, scan = InvestigationAgent().investigate(state)
    assert_clean(incidents, state)
    return state, incidents


def only(incidents, detector: str):
    found = [i for i in incidents if i.detector == detector]
    assert len(found) == 1, f"expected one {detector} incident, got {[str(i.workload) for i in found]}"
    return found[0]


def verdicts(inc) -> dict[str, str]:
    return {h.cause: h.verdict.value for h in inc.diagnosis.hypotheses}


@pytest.fixture
def demo_state():
    state = load_archive(next((SAMPLES / "demo-cluster").iterdir()))
    incidents, _ = InvestigationAgent().investigate(state)
    assert_clean(incidents, state)
    return state, incidents
