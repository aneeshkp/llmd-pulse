"""Common incident and evidence model shared by live and offline modes."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    CRITICAL = 2

    @property
    def label(self) -> str:
        return self.name.lower()


class Status(str, Enum):
    ACTIVE = "active"
    # Positively observed healthy again (live), or healthy at capture time even
    # though Events show an earlier failure (offline).
    RECOVERED = "recovered"
    # The subject/workload was positively observed deleted.
    GONE = "gone"
    # Data source disconnected or stale: last known state is shown, not resolved.
    STALE = "stale"


class Verdict(str, Enum):
    SUPPORTED = "supported"  # evidence directly supports this cause
    POSSIBLE = "possible"  # consistent with evidence, but not established
    RULED_OUT = "ruled_out"  # evidence contradicts this cause
    UNKNOWN = "unknown"  # required evidence is missing


class EvidenceKind(str, Enum):
    OBJECT = "object"  # field of a Kubernetes object
    EVENT = "event"
    LOG = "log"
    DERIVED = "derived"  # computed from other evidence (e.g. free GPUs)
    MISSING = "missing"  # an explicit statement that data is absent


@dataclass(frozen=True)
class ObjRef:
    kind: str
    namespace: str
    name: str
    group: str = ""

    def __str__(self) -> str:
        return f"{self.kind} {self.namespace}/{self.name}" if self.namespace else f"{self.kind} {self.name}"


@dataclass
class Evidence:
    id: str
    kind: EvidenceKind
    summary: str  # sanitised, short
    source: str  # "archive:<path>" or "live:<context>"
    locator: str  # field path, event uid, log file + line
    ref: ObjRef | None = None
    excerpt: str = ""  # sanitised untrusted text (log line, event message)
    observed_at: datetime | None = None
    untrusted: bool = False  # excerpt originates from cluster-controlled text
    from_call: int | None = None  # ToolCall.seq that returned the underlying data
    derived_from: tuple[str, ...] = ()  # for DERIVED evidence: the evidence ids it was computed from

    @staticmethod
    def make_id(*parts: object) -> str:
        h = hashlib.sha1("\x1f".join(str(p) for p in parts).encode()).hexdigest()
        return "ev-" + h[:10]


@dataclass
class Hypothesis:
    cause: str  # stable code, e.g. "gpu.missing_toleration"
    title: str
    verdict: Verdict
    explanation: str
    supporting: list[str] = field(default_factory=list)
    contradicting: list[str] = field(default_factory=list)
    next_check: str = ""


@dataclass
class Diagnosis:
    summary: str
    hypotheses: list[Hypothesis]
    primary_cause: str | None  # set only when evidence singles out one cause
    confidence: str  # "high" | "medium" | "low"
    uncertainty: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    def cited_ids(self) -> set[str]:
        out: set[str] = set()
        for h in self.hypotheses:
            out.update(h.supporting)
            out.update(h.contradicting)
        return out


@dataclass
class Incident:
    key: str
    detector: str
    severity: Severity
    status: Status
    cluster: str
    namespace: str
    workload: ObjRef
    subjects: list[ObjRef]
    title: str
    likely_cause: str
    first_seen: datetime | None
    last_seen: datetime | None
    diagnosis: Diagnosis
    evidence: dict[str, Evidence]
    trace: "object"  # agent.Trace (kept untyped to avoid a cycle)
    status_reason: str = ""

    @staticmethod
    def make_key(cluster: str, detector: str, workload: ObjRef) -> str:
        return f"{cluster}|{detector}|{workload.namespace}|{workload.kind}|{workload.name}"


@dataclass
class CaptureTime:
    value: datetime | None
    source: str  # where the time came from
    confidence: str  # "exact" | "estimated" | "unknown"
