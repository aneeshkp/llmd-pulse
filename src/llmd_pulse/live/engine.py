"""Live mode: list + watch with periodic reconciliation, and incident lifecycle.

Rules:
* A watch that ends normally is restarted from its last resourceVersion.
* HTTP 410 (expired resourceVersion) triggers a relist, then a new watch.
* Any other failure marks the source disconnected and retries with backoff.
* Periodic reconciliation relists everything; objects missing from a
  successful list are positively deleted (tombstoned).
* An ACTIVE incident only becomes RECOVERED when fresh data shows the
  condition gone, GONE when its subjects were observed deleted, and STALE
  (never resolved) while a relevant source is disconnected or stale.
* Events deleted by the API server (TTL) are kept, marked expired.
"""

from __future__ import annotations

import random
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, Protocol

from ..agent import InvestigationAgent
from ..k8s import meta
from ..model import Incident, Status
from ..platform import detect_platform
from ..state import (
    DEPLOYMENT, EVENT, GATEWAY, GK, HTTPROUTE, LLMISVC, LWS, NODE, POD, POOL_V1, POOL_X, REPLICASET, SERVICE,
    STATEFULSET, ClusterState, Coverage, LogExcerpt, normalise_event,
)
from ..model import CaptureTime


class ApiError(Exception):
    def __init__(self, status: int, reason: str = ""):
        super().__init__(f"{status} {reason}".strip())
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Resource:
    gk: GK
    versions: tuple[str, ...]  # tried in order (first that the server serves wins)
    plural: str
    namespaced: bool
    watched: bool = False

    @property
    def kind(self) -> str:
        return self.gk[1]


RESOURCES: list[Resource] = [
    Resource(POD, ("v1",), "pods", True, watched=True),
    Resource(EVENT, ("v1",), "events", True, watched=True),
    Resource(NODE, ("v1",), "nodes", False, watched=True),
    Resource(SERVICE, ("v1",), "services", True),
    Resource(DEPLOYMENT, ("v1",), "deployments", True),
    Resource(REPLICASET, ("v1",), "replicasets", True),
    Resource(STATEFULSET, ("v1",), "statefulsets", True),
    Resource(LWS, ("v1",), "leaderworkersets", True),
    Resource(LLMISVC, ("v1alpha2", "v1alpha1"), "llminferenceservices", True),
    Resource(HTTPROUTE, ("v1",), "httproutes", True),
    Resource(GATEWAY, ("v1",), "gateways", True),
    Resource(POOL_V1, ("v1",), "inferencepools", True),
    Resource(POOL_X, ("v1alpha2",), "inferencepools", True),
]


class Api(Protocol):
    """Read-only cluster access. Implementations must not expose any write verb."""

    def list(self, res: Resource, namespace: str | None) -> tuple[list[dict], str]: ...
    def watch(self, res: Resource, namespace: str | None, resource_version: str | None,
              timeout_seconds: int) -> Iterator[tuple[str, dict]]: ...
    def read_log(self, namespace: str, pod: str, container: str, previous: bool,
                 tail_lines: int, limit_bytes: int) -> str: ...


@dataclass
class SourceHealth:
    connected: bool = False
    last_ok: datetime | None = None
    last_error: str = ""
    disconnected_since: datetime | None = None
    relists: int = 0  # after 410 Gone
    reconnects: int = 0
    resource_version: str | None = None
    coverage: str = Coverage.UNKNOWN


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class TrackedIncident:
    incident: Incident
    opened_at: datetime
    resolved_at: datetime | None = None
    history: list[tuple[datetime, str, str]] = field(default_factory=list)  # (when, status, reason)


class IncidentTracker:
    def __init__(self) -> None:
        self.items: dict[str, TrackedIncident] = {}

    def update(self, found: list[Incident], engine: "LiveEngine", now: datetime) -> list[Incident]:
        keys = set()
        for inc in found:
            keys.add(inc.key)
            prev = self.items.get(inc.key)
            if prev is None:
                if inc.status == Status.ACTIVE and not engine.fresh(inc.namespace, now):
                    inc.status = Status.STALE
                    inc.status_reason = f"last known active; {engine.stale_reason(inc.namespace, now)}"
                t = TrackedIncident(inc, now)
                t.history.append((now, inc.status.value, inc.status_reason))
                self.items[inc.key] = t
                continue
            if prev.incident.first_seen and (not inc.first_seen or prev.incident.first_seen < inc.first_seen):
                inc.first_seen = prev.incident.first_seen
            if inc.status == Status.ACTIVE and not engine.fresh(inc.namespace, now):
                inc.status = Status.STALE
                inc.status_reason = f"last known active; {engine.stale_reason(inc.namespace, now)}"
            if prev.incident.status != inc.status:
                prev.history.append((now, inc.status.value, inc.status_reason))
            prev.incident = inc
            if inc.status == Status.ACTIVE:
                prev.resolved_at = None
        for key, t in self.items.items():
            if key in keys:
                continue
            inc = t.incident
            if inc.status not in (Status.ACTIVE, Status.STALE):
                continue  # recovered/gone incidents are retained as they are
            if not engine.fresh(inc.namespace, now):
                if inc.status != Status.STALE:
                    inc.status = Status.STALE
                    inc.status_reason = f"last known active; {engine.stale_reason(inc.namespace, now)}"
                    t.history.append((now, inc.status.value, inc.status_reason))
                continue
            deleted = [s for s in inc.subjects if engine.observed_deleted((s.group, s.kind), s.namespace, s.name)]
            wl = inc.workload
            wl_gone = engine.observed_deleted((wl.group, wl.kind), wl.namespace, wl.name)
            if wl_gone or (wl.kind == "Pod" and deleted and len(deleted) == len(inc.subjects)):
                inc.status = Status.GONE
                inc.status_reason = "workload observed deleted by a successful list/watch"
            elif deleted:
                inc.status = Status.RECOVERED
                inc.status_reason = "affected pods were replaced and the condition is no longer present in fresh data"
            else:
                inc.status = Status.RECOVERED
                inc.status_reason = "condition no longer present in fresh data"
            t.resolved_at = now
            t.history.append((now, inc.status.value, inc.status_reason))
        return [t.incident for t in self.items.values()]


class LiveEngine:
    def __init__(self, api: Api, cluster: str, namespaces: list[str] | None = None, *,
                 reconcile_interval: float = 60, watch_timeout: int = 300, stale_after: float = 120,
                 log_tail_lines: int = 200, log_limit_bytes: int = 64 * 1024,
                 clock: Callable[[], datetime] = _utcnow, agent: InvestigationAgent | None = None,
                 resources: list[Resource] | None = None):
        self.api = api
        self.namespaces = namespaces or None
        self.reconcile_interval = reconcile_interval
        self.watch_timeout = watch_timeout
        self.stale_after = stale_after
        self.log_tail_lines = log_tail_lines
        self.log_limit_bytes = log_limit_bytes
        self.clock = clock
        self.agent = agent or InvestigationAgent()
        self.resources = resources or RESOURCES
        self.state = ClusterState(cluster=cluster, mode="live", source=f"live:{cluster}")
        self.health: dict[tuple[GK, str | None], SourceHealth] = {}
        self.tracker = IncidentTracker()
        self.incidents: list[Incident] = []
        self.lock = threading.RLock()
        self.version = 0
        self.dirty = True
        self._log_cache: dict[tuple, int] = {}

    # -- scopes ---------------------------------------------------------------
    def scopes(self, res: Resource) -> list[str | None]:
        if not res.namespaced or not self.namespaces:
            return [None]
        return list(self.namespaces)

    def _h(self, gk: GK, ns: str | None) -> SourceHealth:
        return self.health.setdefault((gk, ns), SourceHealth())

    # -- list / reconcile -----------------------------------------------------
    def reconcile(self, res: Resource, ns: str | None) -> bool:
        h = self._h(res.gk, ns)
        now = self.clock()
        try:
            items, rv = self.api.list(res, ns)
        except ApiError as e:
            with self.lock:
                if e.status == 403:
                    h.coverage = Coverage.FORBIDDEN
                    self._mark_cov(res, ns, Coverage.FORBIDDEN)
                    h.connected, h.last_ok, h.last_error = True, now, "forbidden by RBAC"
                elif e.status == 404:
                    h.coverage = Coverage.NOT_INSTALLED
                    self._mark_cov(res, ns, Coverage.NOT_INSTALLED)
                    h.connected, h.last_ok, h.last_error = True, now, "resource not served (CRD not installed)"
                else:
                    self._disconnected(h, now, str(e))
            return False
        except (ConnectionError, OSError, TimeoutError) as e:
            with self.lock:
                self._disconnected(h, now, f"{type(e).__name__}: {e}")
            return False
        with self.lock:
            if res.gk == EVENT:
                seen = set()
                for raw in items:
                    ev = normalise_event(raw, self.state.source)
                    if ev:
                        self.state.add_event(ev)
                        seen.add(ev.key)
                for key, ev in self.state.events.items():
                    if key not in seen and (ns is None or ev.namespace == ns):
                        ev.expired = True
            else:
                listed = set()
                for obj in items:
                    if self.state.add(obj, self.state.source):
                        pass
                    md = meta(obj)
                    listed.add((md.get("namespace") or "", md.get("name")))
                for (gk, ons, name) in list(self.state.objects):
                    if gk == res.gk and (ns is None or ons == ns) and (ons, name) not in listed:
                        self.state.remove(gk, ons, name, now)
            cov = Coverage.PRESENT if items else Coverage.EMPTY
            h.coverage = cov
            self._mark_cov(res, ns, cov)
            if ns is None:
                self.state.coverage.cluster_wide.add(res.gk)
            h.connected, h.last_ok, h.last_error, h.disconnected_since = True, now, "", None
            h.resource_version = rv
            if res.gk == NODE:
                self.state.platform, self.state.platform_evidence = detect_platform(self.state.list(NODE))
            self.state.captured_at = CaptureTime(now, "live", "exact")
            self.dirty = True
        return True

    def _mark_cov(self, res: Resource, ns: str | None, status: str) -> None:
        # ns None = all namespaces (or a cluster-scoped kind): applies cluster-wide.
        self.state.coverage.mark(res.gk, ns or "", status)

    def _disconnected(self, h: SourceHealth, now: datetime, err: str) -> None:
        if h.connected or h.disconnected_since is None:
            h.disconnected_since = now
        h.connected = False
        h.last_error = err

    def reconcile_all(self) -> None:
        for res in self.resources:
            for ns in self.scopes(res):
                self.reconcile(res, ns)

    # -- watch ------------------------------------------------------------------
    def apply(self, res: Resource, ns: str | None, etype: str, obj: dict) -> None:
        now = self.clock()
        h = self._h(res.gk, ns)
        with self.lock:
            md = meta(obj)
            if etype == "BOOKMARK":
                h.resource_version = md.get("resourceVersion") or h.resource_version
                return
            if res.gk == EVENT:
                ev = normalise_event(obj, self.state.source)
                if ev:
                    if etype == "DELETED":
                        cur = self.state.events.get(ev.key)
                        if cur:
                            cur.expired = True
                    else:
                        self.state.add_event(ev)
            elif etype == "DELETED":
                self.state.remove(res.gk, md.get("namespace") or "", md.get("name") or "", now)
            elif etype in ("ADDED", "MODIFIED"):
                self.state.add(obj, self.state.source)
            h.resource_version = md.get("resourceVersion") or h.resource_version
            h.connected, h.last_ok = True, now
            self.state.captured_at = CaptureTime(now, "live", "exact")
            self.dirty = True

    def watch_once(self, res: Resource, ns: str | None) -> str:
        """One watch session. Returns 'ended', 'expired' or 'disconnected'."""
        h = self._h(res.gk, ns)
        if h.resource_version is None and not self.reconcile(res, ns):
            return "disconnected"
        try:
            for etype, obj in self.api.watch(res, ns, h.resource_version, self.watch_timeout):
                if etype == "ERROR":
                    code = (obj or {}).get("code")
                    if code == 410:
                        raise ApiError(410, "Expired")
                    raise ApiError(code or 500, (obj or {}).get("message", ""))
                self.apply(res, ns, etype, obj)
        except ApiError as e:
            if e.status == 410:
                with self.lock:
                    h.relists += 1
                h.resource_version = None
                self.reconcile(res, ns)
                return "expired"
            with self.lock:
                self._disconnected(h, self.clock(), str(e))
                h.reconnects += 1
            return "disconnected"
        except (ConnectionError, OSError, TimeoutError) as e:
            with self.lock:
                self._disconnected(h, self.clock(), f"{type(e).__name__}: {e}")
                h.reconnects += 1
            return "disconnected"
        with self.lock:
            h.connected, h.last_ok = True, self.clock()
        return "ended"

    def run_watch(self, res: Resource, ns: str | None, stop: threading.Event) -> None:
        backoff = 1.0
        while not stop.is_set():
            result = self.watch_once(res, ns)
            if result == "disconnected":
                stop.wait(backoff + random.uniform(0, backoff / 2))
                backoff = min(backoff * 2, 30.0)
            else:
                backoff = 1.0

    # -- freshness --------------------------------------------------------------
    def _relevant(self, namespace: str) -> list[SourceHealth]:
        out = []
        for gk in (POD, EVENT, NODE):
            ns_key = namespace if (self.namespaces and gk != NODE) else None
            h = self.health.get((gk, ns_key))
            out.append(h if h else SourceHealth())
        return out

    def fresh(self, namespace: str, now: datetime) -> bool:
        for h in self._relevant(namespace):
            if h.connected and h.last_ok:
                continue
            if h.last_ok and (now - h.last_ok) <= timedelta(seconds=self.stale_after):
                continue
            return False
        return True

    def stale_reason(self, namespace: str, now: datetime) -> str:
        bad = [h for h in self._relevant(namespace) if not h.connected]
        since = min((h.disconnected_since for h in bad if h.disconnected_since), default=None)
        err = next((h.last_error for h in bad if h.last_error), "no successful sync yet")
        return f"source disconnected since {since:%H:%M:%SZ} ({err})" if since else err

    def observed_deleted(self, gk: GK, namespace: str, name: str) -> bool:
        return (gk, namespace, name) in self.state.tombstones

    # -- logs -------------------------------------------------------------------
    def refresh_logs(self) -> None:
        """Fetch bounded log tails for pods in active crash/readiness incidents."""
        for inc in self.incidents:
            if inc.status != Status.ACTIVE or inc.detector not in ("crash", "readiness", "image-pull"):
                continue
            for s in inc.subjects[:3]:
                pod = self.state.get(POD, s.namespace, s.name)
                if not pod:
                    continue
                for cs in (pod.get("status") or {}).get("containerStatuses") or []:
                    c, restarts = cs.get("name"), cs.get("restartCount", 0)
                    for which, prev in (("current", False), ("previous", True)):
                        if prev and not restarts:
                            continue
                        ck = (s.namespace, s.name, c, which)
                        if self._log_cache.get(ck) == restarts and ck in self.state.logs:
                            continue
                        try:
                            text = self.api.read_log(s.namespace, s.name, c, prev, self.log_tail_lines, self.log_limit_bytes)
                        except (ApiError, ConnectionError, OSError):
                            continue
                        lines = text.splitlines()[-self.log_tail_lines:]
                        with self.lock:
                            self.state.logs[ck] = LogExcerpt(s.namespace, s.name, c, which, lines,
                                                             f"{self.state.source}:pods/{s.name}/log?container={c}"
                                                             + ("&previous=true" if prev else ""), True, 0)
                        self._log_cache[ck] = restarts
                        self.dirty = True

    # -- evaluation -------------------------------------------------------------
    def evaluate(self) -> list[Incident]:
        now = self.clock()
        with self.lock:
            found, _ = self.agent.investigate(self.state)
            self.incidents = self.tracker.update(found, self, now)
            self.version += 1
            self.dirty = False
            return self.incidents

    def start(self, stop: threading.Event) -> list[threading.Thread]:
        threads = []
        self.reconcile_all()
        self.evaluate()
        self.refresh_logs()
        self.evaluate()
        for res in self.resources:
            if res.watched:
                for ns in self.scopes(res):
                    t = threading.Thread(target=self.run_watch, args=(res, ns, stop), daemon=True,
                                         name=f"watch-{res.plural}-{ns or 'all'}")
                    t.start()
                    threads.append(t)

        def loop() -> None:
            last_rec = self.clock()
            while not stop.wait(2.0):
                if (self.clock() - last_rec).total_seconds() >= self.reconcile_interval:
                    self.reconcile_all()
                    last_rec = self.clock()
                if self.dirty:
                    self.evaluate()
                    self.refresh_logs()
                    if self.dirty:
                        self.evaluate()

        t = threading.Thread(target=loop, daemon=True, name="reconcile")
        t.start()
        threads.append(t)
        return threads
