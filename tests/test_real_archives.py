"""Optional checks against real must-gather archives (never committed: they can contain secrets).

    LLMD_PULSE_REAL_ARCHIVES=/path/a:/path/b.tar.gz pytest -m real_archive
"""

from __future__ import annotations

import os

import pytest

from llmd_pulse.agent import InvestigationAgent, assert_clean
from llmd_pulse.offline.loader import load_archive

PATHS = [p for p in os.environ.get("LLMD_PULSE_REAL_ARCHIVES", "").split(":") if p]


@pytest.mark.real_archive
@pytest.mark.skipif(not PATHS, reason="set LLMD_PULSE_REAL_ARCHIVES to run")
@pytest.mark.parametrize("path", PATHS)
def test_real_archive_parses_and_traces_are_clean(path):
    state = load_archive(path)
    assert state.objects or state.events, f"nothing parsed from {path}"
    assert not any(gk[1] in ("Secret", "ConfigMap") for gk, _, _ in state.objects)
    incidents, _ = InvestigationAgent().investigate(state)
    assert_clean(incidents, state)
