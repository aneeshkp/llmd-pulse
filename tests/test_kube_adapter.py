"""The real Kubernetes adapter must turn transport failures into ConnectionError, quickly."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("kubernetes")

from llmd_pulse.cli import main
from llmd_pulse.live.engine import RESOURCES, LiveEngine
from llmd_pulse.live.kube import KubeApi
from llmd_pulse.state import POD

UNREACHABLE = """apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1", insecure-skip-tls-verify: true}}]
users: [{name: u, user: {token: dummy}}]
contexts: [{name: x, context: {cluster: c, user: u}}]
current-context: x
"""


@pytest.fixture
def kubeconfig(tmp_path):
    p = tmp_path / "kc"
    p.write_text(UNREACHABLE)
    return str(p)


def test_unreachable_apiserver_is_a_disconnect_not_a_crash(kubeconfig):
    api = KubeApi(kubeconfig=kubeconfig)
    pods = next(r for r in RESOURCES if r.gk == POD)
    with pytest.raises(ConnectionError):
        api.list(pods, "llm")
    eng = LiveEngine(api, "x", ["llm"])
    t = time.monotonic()
    assert eng.reconcile(pods, "llm") is False
    assert time.monotonic() - t < 30
    h = eng.health[(POD, "llm")]
    assert not h.connected and h.last_error


def test_live_once_reports_disconnected_sources(kubeconfig, capsys):
    assert main(["live", "--kubeconfig", kubeconfig, "-n", "llm", "--once"]) == 3, "unreachable cluster must not exit 0"
    cap = capsys.readouterr()
    assert "source Pod/llm" in cap.out and "ConnectionError" in cap.out
    assert "does not mean healthy" in cap.err
