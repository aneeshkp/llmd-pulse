"""Best-effort timeline from several archives.

Each archive is one snapshot, not a history. Snapshots are ordered by capture
time; gaps between captures are explicit; an incident absent from a later
snapshot is only called absent when its namespace was collected there.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..agent import InvestigationAgent, Trace
from ..k8s import meta
from ..model import Incident
from ..state import POD, ClusterState
from .loader import load_archive

GAP_WARN_SECONDS = 15 * 60


@dataclass
class Snapshot:
    path: str
    state: ClusterState
    incidents: list[Incident]
    scan: Trace

    @property
    def captured(self) -> datetime | None:
        return self.state.captured_at.value if self.state.captured_at else None


@dataclass
class Gap:
    after: int  # gap between snapshots[after] and snapshots[after + 1]
    seconds: float | None


@dataclass
class Timeline:
    snapshots: list[Snapshot]
    gaps: list[Gap] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def history(self, key: str, namespace: str) -> list[str]:
        """Per snapshot: incident status, 'absent' (namespace collected, no incident) or 'not collected'."""
        out = []
        for s in self.snapshots:
            inc = next((i for i in s.incidents if i.key == key), None)
            if inc:
                out.append(inc.status.value)
            elif s.state.coverage.status(POD, namespace) in ("present", "empty"):
                out.append("absent")
            else:
                out.append("not collected")
        return out


def _ns_uids(state: ClusterState) -> set[str]:
    return {meta(o).get("uid") for o in state.list(("", "Namespace")) if meta(o).get("uid")}


def _fingerprint(state: ClusterState) -> tuple:
    pods = sorted((meta(p).get("uid"), meta(p).get("resourceVersion")) for p in state.list(POD))
    t = state.captured_at.value if state.captured_at else None
    return (t.replace(microsecond=0) if t else None, tuple(pods))


def build_timeline(paths: list[str], cluster: str | None = None, agent: InvestigationAgent | None = None) -> Timeline:
    agent = agent or InvestigationAgent()
    states: list[tuple[str, ClusterState]] = []
    notes: list[str] = []
    seen: dict[tuple, str] = {}
    for p in paths:
        st = load_archive(p)
        fp = _fingerprint(st)
        if fp[1] and fp in seen:
            notes.append(f"{Path(p).name} duplicates {Path(seen[fp]).name} (same capture and pod versions); skipped")
            continue
        seen[fp] = p
        states.append((p, st))

    # Only merge archives that look like the same cluster.
    groups: list[list[tuple[str, ClusterState]]] = []
    for item in states:
        uids = _ns_uids(item[1])
        for g in groups:
            g_uids = set().union(*(_ns_uids(s) for _, s in g))
            if uids and g_uids and uids & g_uids:
                g.append(item)
                break
        else:
            groups.append([item])
    if len(groups) > 1:
        notes.append(f"archives belong to {len(groups)} different clusters (no shared namespace UIDs); "
                     "showing the largest group, others listed separately")
    groups.sort(key=len, reverse=True)
    main = groups[0]
    label = cluster or (main[0][1].cluster if len(main) == 1 else f"{main[0][1].platform.lower()}-cluster")
    for _, st in main:
        st.cluster = label
    main.sort(key=lambda x: (x[1].captured_at.value is None, x[1].captured_at.value or datetime.min))
    snaps = []
    for p, st in main:
        incs, scan = agent.investigate(st)
        snaps.append(Snapshot(p, st, incs, scan))
        if st.captured_at and st.captured_at.confidence != "exact":
            notes.append(f"{Path(p).name}: capture time {st.captured_at.confidence} from {st.captured_at.source}")
    for g in groups[1:]:
        notes.append("other cluster: " + ", ".join(Path(p).name for p, _ in g))
    gaps = []
    for i in range(len(snaps) - 1):
        a, b = snaps[i].captured, snaps[i + 1].captured
        gaps.append(Gap(i, (b - a).total_seconds() if a and b else None))
    return Timeline(snaps, gaps, notes)
