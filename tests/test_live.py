"""Live mode against a scripted fake API: watches, reconnects, expiry, repeated Events, deletions."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

from llmd_pulse.agent import assert_clean
from llmd_pulse.live.engine import RESOURCES, ApiError, LiveEngine
from llmd_pulse.model import Status
from llmd_pulse.state import EVENT, POD

T = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
NS = "llm"


def _node(name, taint=True):
    return {"apiVersion": "v1", "kind": "Node",
            "metadata": {"name": name, "uid": f"uid-{name}", "resourceVersion": "1",
                         "labels": {"nvidia.com/gpu.present": "true", "kubernetes.azure.com/cluster": "c"}},
            "spec": {"providerID": f"azure:///x/{name}", **({"taints": [{"key": "sku", "value": "gpu", "effect": "NoSchedule"}]} if taint else {})},
            "status": {"allocatable": {"nvidia.com/gpu": "2", "cpu": "40", "memory": "400Gi"},
                       "conditions": [{"type": "Ready", "status": "True"}]}}


def _owned(kind, api, name, owner_kind, owner_api, owner):
    return {"apiVersion": api, "kind": kind,
            "metadata": {"name": name, "namespace": NS, "uid": f"uid-{name}", "resourceVersion": "1",
                         "ownerReferences": [{"apiVersion": owner_api, "kind": owner_kind, "name": owner, "controller": True}] if owner else []},
            "spec": {}, "status": {"readyReplicas": 0}}


def _pod(rv="10", scheduled=False):
    p = {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": "qwen-abc-1", "namespace": NS, "uid": "uid-pod", "resourceVersion": rv,
                      "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "qwen-abc", "controller": True}]},
         "spec": {"containers": [{"name": "main", "resources": {"limits": {"nvidia.com/gpu": "1"}}}],
                  "tolerations": [{"key": "nvidia.com/gpu", "operator": "Exists", "effect": "NoSchedule"}]},
         "status": {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}}
    if scheduled:
        p["spec"]["nodeName"] = "gpu-0"
        p["spec"]["tolerations"].append({"key": "sku", "operator": "Exists", "effect": "NoSchedule"})
        p["status"] = {"phase": "Running", "conditions": [{"type": "PodScheduled", "status": "True"}, {"type": "Ready", "status": "True"}],
                       "containerStatuses": [{"name": "main", "ready": True, "restartCount": 0, "state": {"running": {}}}]}
    return p


def _event(count=1, uid="uid-ev-1", last=T):
    return {"apiVersion": "v1", "kind": "Event",
            "metadata": {"name": f"qwen-abc-1.{uid}", "namespace": NS, "uid": uid, "resourceVersion": str(100 + count)},
            "involvedObject": {"kind": "Pod", "name": "qwen-abc-1", "namespace": NS, "uid": "uid-pod"},
            "reason": "FailedScheduling", "type": "Warning", "count": count,
            "firstTimestamp": "2026-11-20T09:40:00Z", "lastTimestamp": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "message": "0/2 nodes are available: 2 node(s) had untolerated taint {sku: gpu}. preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.",
            "source": {"component": "default-scheduler"}}


class FakeApi:
    def __init__(self):
        self.store: dict[str, dict[str, dict]] = {
            "pods": {"qwen-abc-1": _pod()},
            "events": {"uid-ev-1": _event()},
            "nodes": {"gpu-0": _node("gpu-0"), "gpu-1": _node("gpu-1")},
            "deployments": {"qwen": _owned("Deployment", "apps/v1", "qwen", "LLMInferenceService", "serving.kserve.io/v1alpha2", "qwen-svc")},
            "replicasets": {"qwen-abc": _owned("ReplicaSet", "apps/v1", "qwen-abc", "Deployment", "apps/v1", "qwen")},
            "llminferenceservices": {"qwen-svc": _owned("LLMInferenceService", "serving.kserve.io/v1alpha2", "qwen-svc", None, None, None)},
        }
        self.scripts: dict[str, list] = {}
        self.down = False
        self.forbidden: set[str] = set()
        self.list_calls: dict[str, int] = {}

    def list(self, res, ns):
        if self.down:
            raise ConnectionError("apiserver unreachable")
        if res.plural in self.forbidden:
            raise ApiError(403, "Forbidden")
        self.list_calls[res.plural] = self.list_calls.get(res.plural, 0) + 1
        if res.plural not in self.store and res.plural not in ("services", "statefulsets"):
            raise ApiError(404, "Not Found")  # CRD not installed
        return [copy.deepcopy(o) for o in self.store.get(res.plural, {}).values()], "500"

    def watch(self, res, ns, rv, timeout):
        if self.down:
            raise ConnectionError("apiserver unreachable")
        script = self.scripts.get(res.plural)
        items = script.pop(0) if script else []
        for it in items:
            if isinstance(it, Exception):
                raise it
            yield it

    def read_log(self, *a, **k):
        return ""


class Clock:
    def __init__(self):
        self.now = T

    def __call__(self):
        return self.now


def _engine(api=None, clock=None):
    api = api or FakeApi()
    clock = clock or Clock()
    eng = LiveEngine(api, "test", clock=clock, stale_after=60)
    eng.reconcile_all()
    eng.evaluate()
    return eng, api, clock


def _res(plural):
    return next(r for r in RESOURCES if r.plural == plural and r.gk[0] in ("", "apps"))


def _gpu(eng):
    return [i for i in eng.incidents if i.detector == "gpu-scheduling" and i.workload.name == "qwen-svc"]


def test_initial_incident_and_clean_trace():
    eng, _, _ = _engine()
    [inc] = _gpu(eng)
    assert inc.status == Status.ACTIVE
    assert inc.diagnosis.primary_cause == "gpu.missing_toleration"
    assert_clean(eng.incidents, eng.state)
    assert eng.state.platform == "AKS"


def test_repeated_events_are_deduplicated():
    eng, api, clock = _engine()
    first_seen = _gpu(eng)[0].first_seen
    api.scripts["events"] = [[("MODIFIED", _event(count=c, last=T + timedelta(minutes=c))) for c in range(2, 7)]
                             + [("MODIFIED", _event(count=6, last=T + timedelta(minutes=6)))]]  # duplicate delivery
    assert eng.watch_once(_res("events"), None) == "ended"
    eng.evaluate()
    evs = [e for e in eng.state.events.values() if e.reason == "FailedScheduling"]
    assert len(evs) == 1 and evs[0].count == 6
    incs = _gpu(eng)
    assert len(incs) == 1, "repeated Events must update, not duplicate, the incident"
    assert incs[0].first_seen == first_seen
    assert incs[0].last_seen == T + timedelta(minutes=6)


def test_watch_expiry_relists_and_keeps_incident():
    eng, api, _ = _engine()
    before = api.list_calls["pods"]
    api.scripts["pods"] = [[ApiError(410, "Expired")]]
    assert eng.watch_once(_res("pods"), None) == "expired"
    h = eng.health[(POD, None)]
    assert h.relists == 1 and h.connected
    assert api.list_calls["pods"] == before + 1
    eng.evaluate()
    assert _gpu(eng)[0].status == Status.ACTIVE


def test_in_stream_410_error_event_relists():
    eng, api, _ = _engine()
    api.scripts["pods"] = [[("ERROR", {"code": 410, "message": "too old resource version"})]]
    assert eng.watch_once(_res("pods"), None) == "expired"
    assert eng.health[(POD, None)].relists == 1


def test_disconnect_marks_stale_never_resolved():
    eng, api, clock = _engine()
    api.down = True
    assert eng.watch_once(_res("pods"), None) == "disconnected"
    eng.reconcile_all()  # every list fails too
    clock.now += timedelta(minutes=10)
    eng.evaluate()
    [inc] = _gpu(eng)
    assert inc.status == Status.STALE
    assert "disconnected" in inc.status_reason
    # reconnect: data is fresh again and the (still pending) pod is active again
    api.down = False
    eng.reconcile_all()
    eng.evaluate()
    assert _gpu(eng)[0].status == Status.ACTIVE


def test_event_expiry_does_not_resolve_incident():
    eng, api, _ = _engine()
    api.scripts["events"] = [[("DELETED", _event())]]
    eng.watch_once(_res("events"), None)
    # The API server also stops listing it.
    api.store["events"].clear()
    eng.reconcile_all()
    eng.evaluate()
    [inc] = _gpu(eng)
    assert inc.status == Status.ACTIVE, "Event TTL expiry must not resolve an incident"
    assert all(e.expired for e in eng.state.events.values())
    assert_clean(eng.incidents, eng.state)  # cited (expired) Events still verify


def test_pod_scheduled_marks_recovered():
    eng, api, _ = _engine()
    api.store["pods"]["qwen-abc-1"] = _pod(rv="20", scheduled=True)
    api.scripts["pods"] = [[("MODIFIED", _pod(rv="20", scheduled=True))]]
    eng.watch_once(_res("pods"), None)
    eng.evaluate()
    [inc] = _gpu(eng)
    assert inc.status == Status.RECOVERED
    assert_clean(eng.incidents, eng.state)


def test_replaced_pods_with_surviving_workload_recover_not_gone():
    eng, api, _ = _engine()
    api.scripts["pods"] = [[("DELETED", _pod(rv="30"))]]
    eng.watch_once(_res("pods"), None)
    api.store["pods"].clear()
    eng.reconcile_all()
    eng.evaluate()
    inc = next(i for i in eng.incidents if i.key == next(k for k in eng.tracker.items if "qwen-svc" in k))
    assert inc.status == Status.RECOVERED and "replaced" in inc.status_reason


def test_deleted_workload_marks_gone():
    eng, api, _ = _engine()
    api.scripts["pods"] = [[("DELETED", _pod(rv="30"))]]
    eng.watch_once(_res("pods"), None)
    for k in ("pods", "replicasets", "deployments", "llminferenceservices"):
        api.store[k].clear()
    eng.reconcile_all()  # deletions observed by successful lists
    eng.evaluate()
    [inc] = _gpu(eng)
    assert inc.status == Status.GONE
    assert (POD, NS, "qwen-abc-1") in eng.state.tombstones
    assert_clean(eng.incidents, eng.state)  # evidence about observed-deleted objects stays grounded


def test_evidence_about_unobserved_missing_object_is_ungrounded():
    eng, _, _ = _engine()
    [inc] = _gpu(eng)
    # Drop the pod without a tombstone: nothing positively observed its deletion.
    del eng.state.objects[(POD, NS, "qwen-abc-1")]
    from llmd_pulse.agent import evaluate_incident
    assert "ungrounded-evidence" in {v.rule for v in evaluate_incident(inc, eng.state)}


def test_forbidden_and_missing_crds_are_reported_not_fatal():
    api = FakeApi()
    api.forbidden = {"services"}
    eng, _, _ = _engine(api)
    cov = eng.state.coverage
    assert cov.status(("", "Service"), NS) == "forbidden"
    assert cov.status(("gateway.networking.k8s.io", "HTTPRoute"), NS) == "not_installed"
    assert _gpu(eng)[0].status == Status.ACTIVE


def test_events_are_bounded():
    eng, api, _ = _engine()
    eng.state.max_events = 50
    api.scripts["events"] = [[("ADDED", _event(uid=f"u{i}")) for i in range(200)]]
    eng.watch_once(_res("events"), None)
    assert len(eng.state.events) == 50
