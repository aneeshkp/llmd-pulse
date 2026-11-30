"""Helpers shared by detectors."""

from __future__ import annotations

from datetime import datetime

from ..agent import Candidate, ReadOnlyTools
from ..k8s import condition, meta, parse_time
from ..model import ObjRef, Severity
from ..state import DEPLOYMENT, LWS, POD, STATEFULSET, NormEvent


def pod_ref(pod: dict) -> ObjRef:
    md = meta(pod)
    return ObjRef("Pod", md.get("namespace") or "", md.get("name") or "")


def group_by_workload(tools: ReadOnlyTools, pods: list[dict]) -> list[Candidate]:
    groups: dict[ObjRef, list[ObjRef]] = {}
    for p in pods:
        chain = tools.call("owner_chain", obj=p)
        wl = chain[-1] if chain else pod_ref(p)
        groups.setdefault(wl, []).append(pod_ref(p))
    return [Candidate(wl, subs) for wl, subs in groups.items()]


def fetch_pods(tools: ReadOnlyTools, subjects: list[ObjRef]) -> list[tuple[ObjRef, dict | None]]:
    return [(s, tools.call("get_object", group="", kind="Pod", namespace=s.namespace, name=s.name)) for s in subjects]


def capture_or_now(tools: ReadOnlyTools) -> datetime | None:
    ct = tools.state.captured_at
    return ct.value if ct else None


def span(events: list[NormEvent], fallback: datetime | None = None) -> tuple[datetime | None, datetime | None]:
    ts_first = [e.first or e.last for e in events if (e.first or e.last)]
    ts_last = [e.last or e.first for e in events if (e.last or e.first)]
    return (min(ts_first) if ts_first else fallback, max(ts_last) if ts_last else fallback)


def workload_severity(tools: ReadOnlyTools, workload: ObjRef, pods: list[dict]) -> Severity:
    """CRITICAL when the workload has no ready replicas, else WARNING."""
    wl = None
    for gk in (DEPLOYMENT, STATEFULSET, LWS):
        if workload.kind == gk[1]:
            wl = tools.call("get_object", group=gk[0], kind=gk[1], namespace=workload.namespace, name=workload.name)
    if wl is not None:
        ready = (wl.get("status") or {}).get("readyReplicas") or 0
        return Severity.CRITICAL if ready == 0 else Severity.WARNING
    siblings = tools.call("list_objects", group=POD[0], kind=POD[1], namespace=workload.namespace)
    names = {meta(p).get("name") for p in pods}
    mine = [p for p in siblings if meta(p).get("name") in names]
    ready = [p for p in mine if (condition(p, "Ready") or {}).get("status") == "True"]
    return Severity.CRITICAL if not ready else Severity.WARNING


def created(obj: dict) -> datetime | None:
    return parse_time(meta(obj).get("creationTimestamp"))
