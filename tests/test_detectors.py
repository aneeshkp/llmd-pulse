"""Image pull, crash, readiness and routing detectors on the multi-incident demo archive."""

from llmd_pulse.model import EvidenceKind, Status

from conftest import verdicts


def _by(incs, detector, name):
    return next(i for i in incs if i.detector == detector and i.workload.name == name)


def test_image_pull_unauthorized(demo_state):
    _, incs = demo_state
    inc = _by(incs, "image-pull", "granite")
    assert inc.diagnosis.primary_cause == "image.unauthorized"
    assert any("never read" in e.summary for e in inc.evidence.values())  # secret names only, never contents


def test_crash_cuda_oom_cites_log_line(demo_state):
    state, incs = demo_state
    inc = _by(incs, "crash", "mistral")
    assert inc.diagnosis.primary_cause == "crash.cuda_oom"
    logs = [e for e in inc.evidence.values() if e.kind == EvidenceKind.LOG]
    assert logs and "CUDA out of memory" in logs[0].excerpt
    assert logs[0].locator.startswith("log:llm/mistral-kserve-58f6d7c9b-q7r4t/main/previous")


def test_readiness_probe_failures(demo_state):
    _, incs = demo_state
    inc = _by(incs, "readiness", "phi")
    assert inc.status == Status.ACTIVE
    assert inc.diagnosis.primary_cause == "ready.endpoint_not_listening"
    assert "630s" in inc.diagnosis.hypotheses[0].explanation  # startup probe budget computed from the spec


def test_readiness_does_not_double_report_image_pull(demo_state):
    _, incs = demo_state
    assert not [i for i in incs if i.detector == "readiness" and i.workload.name == "granite"]


def test_httproute_to_missing_inferencepool(demo_state):
    _, incs = demo_state
    inc = _by(incs, "routing", "gemma-route")
    assert inc.diagnosis.primary_cause == "route.pool_missing"
    h = inc.diagnosis.hypotheses[0]
    # ResolvedRefs=False corroborates rather than becoming a second cause
    assert any("ResolvedRefs=False" in inc.evidence[e].summary for e in h.supporting)
    assert any(inc.evidence[e].kind == EvidenceKind.MISSING for e in h.supporting)
    # the parent Gateway lives in a namespace that was not collected: reported, not assumed
    assert any("not collected" in m for m in inc.diagnosis.missing)


def test_inferencepool_without_endpoints_or_epp(demo_state):
    _, incs = demo_state
    inc = _by(incs, "routing", "orphan-pool")
    v = verdicts(inc)
    assert v["pool.no_endpoints"] == "supported"
    assert v["pool.epp_service_missing"] == "supported"
    assert inc.diagnosis.primary_cause is None


def test_pool_with_only_unready_pods(demo_state):
    _, incs = demo_state
    inc = _by(incs, "routing", "qwen")
    assert verdicts(inc)["pool.no_ready_endpoints"] == "supported"


def test_gpu_secondary_blocker_is_not_overclaimed(demo_state):
    _, incs = demo_state
    inc = _by(incs, "gpu-scheduling", "qwen")
    v = verdicts(inc)
    assert inc.diagnosis.primary_cause == "gpu.insufficient_capacity"
    assert v["gpu.missing_toleration"] == "possible"  # tainted node is also full: toleration alone would not help
