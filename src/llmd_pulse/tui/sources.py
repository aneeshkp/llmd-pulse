"""Data sources the TUI renders: an offline timeline (one or more snapshots) or a live engine."""

from __future__ import annotations

import threading

from ..model import Incident
from ..offline.timeline import Timeline
from ..state import ClusterState


class OfflineSource:
    mode = "offline"

    def __init__(self, timeline: Timeline):
        self.timeline = timeline
        self.index = len(timeline.snapshots) - 1
        self.version = 0

    @property
    def snapshot_count(self) -> int:
        return len(self.timeline.snapshots)

    def current(self) -> tuple[ClusterState, list[Incident]]:
        s = self.timeline.snapshots[self.index]
        return s.state, s.incidents

    def select(self, index: int) -> bool:
        index = max(0, min(index, self.snapshot_count - 1))
        if index == self.index:
            return False
        self.index = index
        self.version += 1
        return True

    def refresh(self) -> None:
        pass

    def health_text(self) -> str:
        return ""

    def stop(self) -> None:
        pass


class LiveSource:
    mode = "live"
    timeline = None
    snapshot_count = 1
    index = 0

    def __init__(self, engine):
        self.engine = engine
        self.stop_event = threading.Event()
        self.threads = []

    def start(self) -> None:
        self.threads = self.engine.start(self.stop_event)

    @property
    def version(self) -> int:
        return self.engine.version

    def current(self) -> tuple[ClusterState, list[Incident]]:
        with self.engine.lock:
            return self.engine.state, list(self.engine.incidents)

    def select(self, index: int) -> bool:
        return False

    def refresh(self) -> None:
        threading.Thread(target=lambda: (self.engine.reconcile_all(), self.engine.evaluate()), daemon=True).start()

    def health_text(self) -> str:
        bad = [(gk[1], ns, h) for (gk, ns), h in self.engine.health.items() if not h.connected]
        relists = sum(h.relists for h in self.engine.health.values())
        reconnects = sum(h.reconnects for h in self.engine.health.values())
        forbidden = sorted({gk[1] for (gk, _), h in self.engine.health.items() if h.coverage == "forbidden"})
        parts = [f"relists {relists}", f"reconnects {reconnects}"]
        if bad:
            parts.insert(0, "DISCONNECTED: " + ", ".join(f"{k}{'/' + ns if ns else ''}" for k, ns, _ in bad[:4]))
        else:
            parts.insert(0, "watches healthy")
        if forbidden:
            parts.append("forbidden: " + ", ".join(forbidden))
        return " · ".join(parts)

    def stop(self) -> None:
        self.stop_event.set()
