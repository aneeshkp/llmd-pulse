"""Normalised cluster state, shared by the live engine and the archive loader."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

from .k8s import api_group, controller_owner, meta, parse_time
from .model import CaptureTime, ObjRef

GK = tuple[str, str]  # (api group, kind)

POD: GK = ("", "Pod")
NODE: GK = ("", "Node")
SERVICE: GK = ("", "Service")
EVENT: GK = ("", "Event")
REPLICASET: GK = ("apps", "ReplicaSet")
DEPLOYMENT: GK = ("apps", "Deployment")
STATEFULSET: GK = ("apps", "StatefulSet")
LWS: GK = ("leaderworkerset.x-k8s.io", "LeaderWorkerSet")
LLMISVC: GK = ("serving.kserve.io", "LLMInferenceService")
HTTPROUTE: GK = ("gateway.networking.k8s.io", "HTTPRoute")
GATEWAY: GK = ("gateway.networking.k8s.io", "Gateway")
POOL_V1: GK = ("inference.networking.k8s.io", "InferencePool")
POOL_X: GK = ("inference.networking.x-k8s.io", "InferencePool")

# Kinds never ingested: they can hold credentials and are not needed to diagnose.
SKIPPED_KINDS = {"Secret", "ConfigMap"}

_DROP_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration",)


def strip_object(obj: dict) -> dict:
    md = obj.get("metadata")
    if isinstance(md, dict):
        md.pop("managedFields", None)
        ann = md.get("annotations")
        if isinstance(ann, dict):
            for a in _DROP_ANNOTATIONS:
                ann.pop(a, None)
    return obj


@dataclass
class NormEvent:
    uid: str
    namespace: str
    involved: ObjRef
    involved_uid: str
    reason: str
    message: str  # raw (untrusted); sanitise before display
    type: str
    count: int
    first: datetime | None
    last: datetime | None
    component: str
    source: str
    expired: bool = False  # deleted by the API server (TTL); kept for evidence continuity

    @property
    def key(self) -> str:
        return self.uid or f"{self.namespace}|{self.involved.kind}|{self.involved.name}|{self.reason}|{self.message[:200]}"


def normalise_event(raw: dict, source: str) -> NormEvent | None:
    """Accepts core/v1 Event and events.k8s.io/v1 Event shapes."""
    md = meta(raw)
    inv = raw.get("involvedObject") or raw.get("regarding") or {}
    if not inv:
        return None
    series = raw.get("series") or {}
    count = raw.get("count") or raw.get("deprecatedCount") or series.get("count") or 1
    first = parse_time(raw.get("firstTimestamp") or raw.get("deprecatedFirstTimestamp") or raw.get("eventTime"))
    last = parse_time(
        series.get("lastObservedTime") or raw.get("lastTimestamp")
        or raw.get("deprecatedLastTimestamp") or raw.get("eventTime")
    ) or first
    return NormEvent(
        uid=md.get("uid") or "",
        namespace=md.get("namespace") or inv.get("namespace") or "",
        involved=ObjRef(inv.get("kind") or "", inv.get("namespace") or md.get("namespace") or "", inv.get("name") or "",
                        api_group(inv.get("apiVersion"))),
        involved_uid=inv.get("uid") or "",
        reason=raw.get("reason") or "",
        message=raw.get("message") or raw.get("note") or "",
        type=raw.get("type") or "",
        count=int(count),
        first=first,
        last=last,
        component=(raw.get("source") or {}).get("component") or raw.get("reportingComponent") or raw.get("reportingController") or "",
        source=source,
    )


@dataclass
class LogExcerpt:
    namespace: str
    pod: str
    container: str
    which: str  # "current" | "previous"
    lines: list[str]  # raw tail (untrusted), bounded
    source: str
    truncated: bool
    first_line_no: int  # 1-based line number of lines[0] in the original, when known (0 = unknown)


class Coverage:
    """What was collected, so absence can be told apart from not-collected."""

    PRESENT = "present"
    EMPTY = "empty"  # collected, zero objects
    NOT_COLLECTED = "not_collected"
    NOT_INSTALLED = "not_installed"  # CRD absent from the cluster
    FORBIDDEN = "forbidden"
    UNKNOWN = "unknown"

    def __init__(self) -> None:
        self._s: dict[tuple[GK, str], str] = {}
        self.namespaces_full: set[str] = set()  # namespaces where every installed kind was collected
        self.installed: set[GK] | None = None  # None = unknown (no api-resources listing)
        self.cluster_wide: set[GK] = set()  # kinds collected across all namespaces

    def mark(self, gk: GK, namespace: str, status: str) -> None:
        cur = self._s.get((gk, namespace))
        if cur == self.PRESENT:
            return
        self._s[(gk, namespace)] = status

    def status(self, gk: GK, namespace: str = "") -> str:
        s = self._s.get((gk, namespace))
        if s:
            return s
        if namespace and self._s.get((gk, "")) in (self.FORBIDDEN, self.NOT_INSTALLED):
            return self._s[(gk, "")]
        if gk in self.cluster_wide:
            return self.EMPTY
        if self.installed is not None and gk not in self.installed:
            return self.NOT_INSTALLED
        if namespace and namespace in self.namespaces_full and self.installed is not None:
            return self.EMPTY
        return self.UNKNOWN

    def known(self, gk: GK, namespace: str = "") -> bool:
        """True when absence of an object can be trusted as non-existence."""
        return self.status(gk, namespace) in (self.PRESENT, self.EMPTY, self.NOT_INSTALLED)


@dataclass
class ClusterState:
    cluster: str
    mode: str  # "live" | "offline"
    source: str
    platform: str = "unknown"
    platform_evidence: str = ""
    archive_format: str = ""
    captured_at: CaptureTime | None = None
    objects: dict[tuple[GK, str, str], dict] = field(default_factory=dict)
    events: "OrderedDict[str, NormEvent]" = field(default_factory=OrderedDict)
    logs: dict[tuple[str, str, str, str], LogExcerpt] = field(default_factory=dict)
    coverage: Coverage = field(default_factory=Coverage)
    notes: list[str] = field(default_factory=list)
    # live mode: positively observed deletions (gk, ns, name) -> when
    tombstones: dict[tuple[GK, str, str], datetime] = field(default_factory=dict)
    object_source: dict[tuple[GK, str, str], str] = field(default_factory=dict)
    max_events: int = 5000

    # -- objects -------------------------------------------------------------
    def add(self, obj: dict, source: str) -> bool:
        kind = obj.get("kind")
        if not kind or kind in SKIPPED_KINDS:
            return False
        md = meta(obj)
        name = md.get("name")
        if not name:
            return False
        gk = (api_group(obj.get("apiVersion")), kind)
        key = (gk, md.get("namespace") or "", name)
        old = self.objects.get(key)
        if old is not None and _rv(old) > _rv(obj):
            return False
        self.objects[key] = strip_object(obj)
        self.object_source[key] = source
        self.tombstones.pop(key, None)
        return True

    def remove(self, gk: GK, namespace: str, name: str, when: datetime) -> None:
        key = (gk, namespace, name)
        self.objects.pop(key, None)
        self.tombstones[key] = when

    def get(self, gk: GK, namespace: str, name: str) -> dict | None:
        return self.objects.get((gk, namespace, name))

    def list(self, gk: GK, namespace: str | None = None) -> list[dict]:
        return [o for (g, ns, _), o in self.objects.items() if g == gk and (namespace is None or ns == namespace)]

    def source_of(self, gk: GK, namespace: str, name: str) -> str:
        return self.object_source.get((gk, namespace, name), self.source)

    # -- events --------------------------------------------------------------
    def add_event(self, ev: NormEvent) -> None:
        old = self.events.get(ev.key)
        if old is not None:
            old.count = max(old.count, ev.count)
            if ev.first and (not old.first or ev.first < old.first):
                old.first = ev.first
            if ev.last and (not old.last or ev.last > old.last):
                old.last = ev.last
                old.message = ev.message
            old.expired = False
            self.events.move_to_end(ev.key)
            return
        self.events[ev.key] = ev
        while len(self.events) > self.max_events:
            self.events.popitem(last=False)

    def events_for(self, kind: str, namespace: str, name: str) -> list[NormEvent]:
        return sorted(
            (e for e in self.events.values()
             if e.involved.kind == kind and e.involved.name == name and e.involved.namespace == namespace),
            key=event_sort_key,
        )

    # -- ownership -----------------------------------------------------------
    def owner_chain(self, obj: dict) -> list[ObjRef]:
        """Controller chain from obj upward, e.g. Pod -> ReplicaSet -> Deployment -> LLMInferenceService."""
        chain: list[ObjRef] = []
        ns = meta(obj).get("namespace") or ""
        cur = obj
        for _ in range(6):
            o = controller_owner(cur)
            if not o:
                break
            ref = ObjRef(o.get("kind") or "", ns, o.get("name") or "", api_group(o.get("apiVersion")))
            chain.append(ref)
            nxt = self.get((ref.group, ref.kind), ns, ref.name)
            if nxt is None:
                break
            cur = nxt
        return chain

    def workload_of(self, pod: dict) -> ObjRef:
        md = meta(pod)
        chain = self.owner_chain(pod)
        if chain:
            return chain[-1]
        return ObjRef("Pod", md.get("namespace") or "", md.get("name") or "")

    def time_range(self) -> tuple[datetime | None, datetime | None]:
        ts = [t for e in self.events.values() for t in (e.first, e.last) if t]
        return (min(ts), max(ts)) if ts else (None, None)


def event_sort_key(e: NormEvent) -> float:
    t = e.last or e.first
    return t.timestamp() if t else 0.0


def _rv(obj: dict) -> int:
    try:
        return int(meta(obj).get("resourceVersion") or 0)
    except (TypeError, ValueError):
        return 0


def iter_items(doc: object) -> Iterable[dict]:
    """Flatten List/EventList/single-object YAML documents."""
    if not isinstance(doc, dict):
        return
    if "items" in doc and isinstance(doc.get("items"), list) and str(doc.get("kind", "")).endswith("List"):
        for it in doc["items"]:
            if isinstance(it, dict):
                yield it
    elif doc.get("kind"):
        yield doc
