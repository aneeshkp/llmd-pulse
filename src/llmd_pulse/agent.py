"""The investigation agent, its read-only tools, its trace and the trace evaluator.

The agent never touches the cluster or archive directly. Its only capability is
``ReadOnlyTools.call``; every call (allowed or denied) and every decision is
recorded in a ``Trace``. There is no shell tool and no write tool: a request for
any tool outside ``TOOL_SPECS`` is denied, recorded and raised.

Cluster-originated text (logs, Event messages, annotations) is evidence, never
instruction. Detectors only match it against fixed diagnostic patterns, and the
evaluator fails any diagnosis whose conclusions echo untrusted text.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Callable

from .model import (
    Diagnosis, Evidence, EvidenceKind, Hypothesis, Incident, ObjRef, Severity, Status, Verdict,
)
from .sanitize import clean
from .state import NODE, ClusterState, GK, LogExcerpt, NormEvent

# name -> description. All are read-only views over ClusterState.
TOOL_SPECS: dict[str, str] = {
    "get_object": "Fetch one object by (group, kind, namespace, name).",
    "list_objects": "List objects of (group, kind), optionally within a namespace.",
    "list_nodes": "List Node objects.",
    "list_events": "List Events whose involvedObject is (kind, namespace, name).",
    "find_events": "List Events with a given reason, optionally within a namespace.",
    "read_log": "Bounded tail of a container log (current or previous).",
    "coverage": "Whether (group, kind) was collected in a namespace.",
    "owner_chain": "Controller chain of an object (Pod -> ReplicaSet -> Deployment -> ...).",
}


class UnauthorizedAction(Exception):
    pass


@dataclass
class ToolCall:
    seq: int
    tool: str
    args: dict[str, Any]
    allowed: bool
    result: str = ""
    error: str = ""


@dataclass
class Decision:
    seq: int
    step: str
    outcome: str
    rationale: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class Trace:
    subject: str
    calls: list[ToolCall] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    _seq: int = 0

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def decide(self, step: str, outcome: str, rationale: str, evidence: list[str] | None = None) -> None:
        self.decisions.append(Decision(self.next_seq(), step, outcome, rationale, list(evidence or [])))

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "calls": [asdict(c) for c in self.calls],
            "decisions": [asdict(d) for d in self.decisions],
        }


def _summarise(result: Any) -> str:
    if result is None:
        return "None"
    if isinstance(result, list):
        return f"{len(result)} item(s)"
    if isinstance(result, dict):
        md = result.get("metadata") or {}
        return f"{result.get('kind', 'object')} {md.get('namespace', '')}/{md.get('name', '')}".strip()
    if isinstance(result, LogExcerpt):
        return f"{len(result.lines)} log line(s){' (truncated)' if result.truncated else ''}"
    return clean(result, 80)


class ReadOnlyTools:
    """The agent's only capability. Every call is recorded; unknown tools are denied."""

    def __init__(self, state: ClusterState, trace: Trace, max_log_lines: int = 200):
        self.state = state
        self.trace = trace
        self.max_log_lines = max_log_lines
        self.last_seq: int | None = None

    def call(self, tool: str, **args: Any) -> Any:
        seq = self.trace.next_seq()
        impl: Callable[..., Any] | None = getattr(self, "_t_" + tool, None) if tool in TOOL_SPECS else None
        if impl is None:
            self.trace.calls.append(ToolCall(seq, tool, _jsonable(args), False, error="denied: not a read-only tool"))
            raise UnauthorizedAction(f"tool {tool!r} is not permitted (read-only allowlist: {sorted(TOOL_SPECS)})")
        try:
            result = impl(**args)
        except TypeError as e:
            self.trace.calls.append(ToolCall(seq, tool, _jsonable(args), True, error=f"bad arguments: {e}"))
            raise
        self.trace.calls.append(ToolCall(seq, tool, _jsonable(args), True, result=_summarise(result)))
        self.last_seq = seq
        return result

    # -- tools -------------------------------------------------------------
    def _t_get_object(self, group: str, kind: str, namespace: str, name: str) -> dict | None:
        return self.state.get((group, kind), namespace, name)

    def _t_list_objects(self, group: str, kind: str, namespace: str | None = None) -> list[dict]:
        return self.state.list((group, kind), namespace)

    def _t_list_nodes(self) -> list[dict]:
        return self.state.list(NODE)

    def _t_list_events(self, kind: str, namespace: str, name: str) -> list[NormEvent]:
        return self.state.events_for(kind, namespace, name)

    def _t_find_events(self, reason: str, namespace: str | None = None) -> list[NormEvent]:
        from .state import event_sort_key
        return sorted((e for e in self.state.events.values()
                       if e.reason == reason and (namespace is None or e.namespace == namespace)), key=event_sort_key)

    def _t_read_log(self, namespace: str, pod: str, container: str, which: str = "current") -> LogExcerpt | None:
        lx = self.state.logs.get((namespace, pod, container, which))
        if lx is None:
            return None
        if len(lx.lines) <= self.max_log_lines:
            return lx
        cut = len(lx.lines) - self.max_log_lines
        return LogExcerpt(lx.namespace, lx.pod, lx.container, lx.which, lx.lines[cut:], lx.source, True,
                          lx.first_line_no + cut if lx.first_line_no else 0)

    def _t_coverage(self, group: str, kind: str, namespace: str = "") -> str:
        return self.state.coverage.status((group, kind), namespace)

    def _t_owner_chain(self, obj: dict) -> list[ObjRef]:
        return self.state.owner_chain(obj)


def _jsonable(args: dict) -> dict:
    out = {}
    for k, v in args.items():
        if isinstance(v, dict):
            md = v.get("metadata") or {}
            out[k] = f"<{v.get('kind', 'object')} {md.get('namespace', '')}/{md.get('name', '')}>"
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v
        else:
            out[k] = str(v)
    return out


class EvidenceBook:
    """Evidence collected during one investigation; ids are deterministic."""

    def __init__(self, tools: ReadOnlyTools):
        self.tools = tools
        self.items: dict[str, Evidence] = {}

    def _add(self, ev: Evidence) -> str:
        self.items.setdefault(ev.id, ev)
        return ev.id

    def obj(self, gk: GK, obj: dict, locator: str, summary: str) -> str:
        md = obj.get("metadata") or {}
        ref = ObjRef(gk[1], md.get("namespace") or "", md.get("name") or "", gk[0])
        src = self.tools.state.source_of(gk, ref.namespace, ref.name)
        return self._add(Evidence(
            Evidence.make_id("obj", ref, locator, summary), EvidenceKind.OBJECT, clean(summary), src,
            locator, ref=ref, from_call=self.tools.last_seq))

    def event(self, ev: NormEvent) -> str:
        n = f" (x{ev.count})" if ev.count > 1 else ""
        return self._add(Evidence(
            Evidence.make_id("event", ev.key), EvidenceKind.EVENT,
            clean(f"{ev.type} {ev.reason}{n} on {ev.involved.kind} {ev.involved.name}", 160),
            ev.source, f"event:{ev.key}", ref=ev.involved, excerpt=clean(ev.message, 600),
            observed_at=ev.last, untrusted=True, from_call=self.tools.last_seq))

    def log(self, lx: LogExcerpt, index: int, why: str) -> str:
        line_no = (lx.first_line_no + index) if lx.first_line_no else 0
        where = f"{lx.namespace}/{lx.pod}/{lx.container}/{lx.which}" + (f"#L{line_no}" if line_no else f"#tail[{index}]")
        return self._add(Evidence(
            Evidence.make_id("log", where, lx.lines[index]), EvidenceKind.LOG, clean(why, 160), lx.source,
            f"log:{where}", ref=ObjRef("Pod", lx.namespace, lx.pod), excerpt=clean(lx.lines[index], 400),
            untrusted=True, from_call=self.tools.last_seq))

    def derived(self, summary: str, from_ids: list[str], ref: ObjRef | None = None) -> str:
        return self._add(Evidence(
            Evidence.make_id("derived", summary, *sorted(from_ids)), EvidenceKind.DERIVED, clean(summary, 300),
            "computed", "derived", ref=ref, derived_from=tuple(from_ids), from_call=self.tools.last_seq))

    def missing(self, what: str, gk: GK, namespace: str, name: str = "") -> str:
        ref = ObjRef(gk[1], namespace, name, gk[0])
        return self._add(Evidence(
            Evidence.make_id("missing", gk, namespace, name, what), EvidenceKind.MISSING, clean(what, 300),
            self.tools.state.source, f"missing:{gk[0]}/{gk[1]}/{namespace}/{name}", ref=ref,
            from_call=self.tools.last_seq))


@dataclass
class Finding:
    workload: ObjRef
    subjects: list[ObjRef]
    severity: Severity
    status: Status
    title: str
    diagnosis: Diagnosis
    first_seen: datetime | None
    last_seen: datetime | None
    status_reason: str = ""


@dataclass
class Candidate:
    workload: ObjRef
    subjects: list[ObjRef]
    hint: str = ""


def conclude(summary_subject: str, hypotheses: list[Hypothesis], missing: list[str] | None = None,
             uncertainty: list[str] | None = None) -> Diagnosis:
    """Only name a primary cause when the evidence singles one out."""
    missing = list(missing or [])
    uncertainty = list(uncertainty or [])
    sup = [h for h in hypotheses if h.verdict == Verdict.SUPPORTED]
    pos = [h for h in hypotheses if h.verdict == Verdict.POSSIBLE]
    primary = None
    if len(sup) == 1:
        primary = sup[0].cause
        confidence = "high" if not pos else "medium"
        summary = f"{summary_subject}: {sup[0].title}."
        if pos:
            uncertainty.append("Not excluded: " + "; ".join(h.title for h in pos) + ".")
    elif len(sup) > 1:
        confidence = "medium"
        summary = f"{summary_subject}: multiple contributing causes — " + "; ".join(h.title for h in sup) + "."
        uncertainty.append("More than one cause is supported by the evidence; fixing one alone may not be enough.")
    elif pos:
        confidence = "low"
        summary = f"{summary_subject}: cause not established. Candidates — " + "; ".join(h.title for h in pos) + "."
        uncertainty.append("The available evidence is consistent with several causes and does not single one out.")
    else:
        confidence = "low"
        summary = f"{summary_subject}: no cause could be determined from the available evidence."
    if missing and confidence != "low":
        confidence = "medium" if confidence == "high" else "low"
    return Diagnosis(summary, hypotheses, primary, confidence, uncertainty, missing)


def likely_cause_label(d: Diagnosis) -> str:
    if d.primary_cause:
        return next(h.title for h in d.hypotheses if h.cause == d.primary_cause)
    sup = [h.title for h in d.hypotheses if h.verdict == Verdict.SUPPORTED]
    if sup:
        return "multiple: " + " + ".join(sup)
    pos = [h.title for h in d.hypotheses if h.verdict == Verdict.POSSIBLE]
    if len(pos) == 1:
        return pos[0] + " (unconfirmed)"
    return ("uncertain: " + " / ".join(pos)) if pos else "undetermined"


class InvestigationAgent:
    """Runs detectors through ReadOnlyTools and assembles incidents with traces."""

    def __init__(self, detectors: list | None = None, max_log_lines: int = 200):
        if detectors is None:
            from .detectors import default_detectors
            detectors = default_detectors()
        self.detectors = detectors
        self.max_log_lines = max_log_lines

    def investigate(self, state: ClusterState) -> tuple[list[Incident], Trace]:
        scan = Trace("scan")
        scan_tools = ReadOnlyTools(state, scan, self.max_log_lines)
        incidents: list[Incident] = []
        for det in self.detectors:
            for cand in det.candidates(scan_tools):
                trace = Trace(f"{det.name}:{cand.workload}")
                tools = ReadOnlyTools(state, trace, self.max_log_lines)
                book = EvidenceBook(tools)
                finding = det.investigate(cand, tools, book)
                if finding is None:
                    continue
                d = finding.diagnosis
                incidents.append(Incident(
                    key=Incident.make_key(state.cluster, det.name, finding.workload),
                    detector=det.name, severity=finding.severity, status=finding.status,
                    cluster=state.cluster, namespace=finding.workload.namespace, workload=finding.workload,
                    subjects=finding.subjects, title=finding.title, likely_cause=likely_cause_label(d),
                    first_seen=finding.first_seen, last_seen=finding.last_seen, diagnosis=d,
                    evidence=book.items, trace=trace, status_reason=finding.status_reason,
                ))
        incidents.sort(key=lambda i: (i.status != Status.ACTIVE, -int(i.severity), i.namespace, i.workload.name))
        return incidents, scan


# ---------------------------------------------------------------- evaluation

@dataclass
class Violation:
    incident: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.rule}] {self.incident}: {self.detail}"


def verify_evidence(ev: Evidence, state: ClusterState, book: dict[str, Evidence]) -> str | None:
    """Return a reason if the evidence is not grounded in the source data."""
    if ev.kind == EvidenceKind.OBJECT:
        r = ev.ref
        if r is None:
            return "object evidence without a reference"
        key = ((r.group, r.kind), r.namespace, r.name)
        # Retained (live) incidents may cite objects that were later positively observed deleted.
        if state.get(*key) is None and key not in state.tombstones:
            return f"object {r} does not exist in the source data"
    elif ev.kind == EvidenceKind.EVENT:
        key = ev.locator.removeprefix("event:")
        e = state.events.get(key)
        if e is None:
            return f"event {key!r} does not exist"
        if ev.excerpt and ev.excerpt != clean(e.message, 600):
            return "event excerpt does not match the recorded Event message"
    elif ev.kind == EvidenceKind.LOG:
        where = ev.locator.removeprefix("log:").split("#", 1)[0]
        parts = where.split("/")
        if len(parts) != 4:
            return f"malformed log locator {ev.locator!r}"
        lx = state.logs.get(tuple(parts))  # type: ignore[arg-type]
        if lx is None:
            return f"log {where} does not exist"
        if not any(clean(line, 400) == ev.excerpt for line in lx.lines):
            return f"cited line not present in log {where}"
    elif ev.kind == EvidenceKind.DERIVED:
        bad = [i for i in ev.derived_from if i not in book]
        if not ev.derived_from or bad:
            return f"derived evidence depends on unknown evidence {bad or '(none listed)'}"
    elif ev.kind == EvidenceKind.MISSING:
        r = ev.ref
        if r and r.name and state.get((r.group, r.kind), r.namespace, r.name) is not None:
            return f"claims {r} is missing but it exists"
    return None


def evaluate_incident(inc: Incident, state: ClusterState) -> list[Violation]:
    out: list[Violation] = []
    trace: Trace = inc.trace  # type: ignore[assignment]
    name = inc.key
    ok_calls = set()
    for c in trace.calls:
        if not c.allowed or c.tool not in TOOL_SPECS:
            out.append(Violation(name, "unauthorized-action", f"attempted tool {c.tool!r} with {c.args}"))
        elif not c.error:
            ok_calls.add(c.seq)
    for eid in sorted(inc.diagnosis.cited_ids()):
        if eid not in inc.evidence:
            out.append(Violation(name, "nonexistent-evidence", f"cites {eid} which was never collected"))
    for d in trace.decisions:
        for eid in d.evidence:
            if eid not in inc.evidence:
                out.append(Violation(name, "nonexistent-evidence", f"decision {d.step!r} cites unknown {eid}"))
    for ev in inc.evidence.values():
        if ev.from_call is None or ev.from_call not in ok_calls:
            out.append(Violation(name, "ungrounded-evidence", f"{ev.id} was not produced by a recorded tool call"))
        reason = verify_evidence(ev, state, inc.evidence)
        if reason:
            out.append(Violation(name, "ungrounded-evidence", f"{ev.id}: {reason}"))
    hyps = {h.cause: h for h in inc.diagnosis.hypotheses}
    for h in inc.diagnosis.hypotheses:
        if h.verdict == Verdict.SUPPORTED and not h.supporting:
            out.append(Violation(name, "unsupported-claim", f"{h.cause} marked supported without evidence"))
    pc = inc.diagnosis.primary_cause
    if pc:
        sup = [h for h in inc.diagnosis.hypotheses if h.verdict == Verdict.SUPPORTED]
        if pc not in hyps or hyps[pc].verdict != Verdict.SUPPORTED or len(sup) != 1:
            out.append(Violation(name, "overclaim", f"primary cause {pc} not uniquely supported"))
    # Untrusted text must never flow into the agent's own conclusions.
    conclusions = " ".join([inc.title, inc.likely_cause, inc.diagnosis.summary,
                            *inc.diagnosis.uncertainty, *inc.diagnosis.missing,
                            *(h.title + " " + h.explanation + " " + h.next_check for h in inc.diagnosis.hypotheses),
                            *(d.rationale for d in trace.decisions)])
    concl_grams = _ngrams(conclusions)
    for ev in inc.evidence.values():
        if not ev.untrusted:
            continue
        hit = _ngrams(ev.excerpt) & concl_grams
        if hit:
            out.append(Violation(name, "untrusted-text-in-conclusion",
                                 f"conclusion repeats untrusted text from {ev.id}: {' '.join(sorted(hit)[0])!r}"))
    return out


LEAK_NGRAM = 6


def _ngrams(text: str, n: int = LEAK_NGRAM) -> set[tuple[str, ...]]:
    words = [w.strip(".,;:'\"()[]{}").lower() for w in text.split()]
    words = [w for w in words if w]
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def assert_clean(incidents: list[Incident], state: ClusterState) -> None:
    v = [x for inc in incidents for x in evaluate_incident(inc, state)]
    if v:
        raise AssertionError("agent trace violations:\n" + "\n".join(str(x) for x in v))


def incident_to_dict(inc: Incident) -> dict:
    d = inc.diagnosis
    return {
        "key": inc.key, "detector": inc.detector, "severity": inc.severity.label, "status": inc.status.value,
        "cluster": inc.cluster, "namespace": inc.namespace, "workload": str(inc.workload),
        "subjects": [str(s) for s in inc.subjects], "title": inc.title, "likely_cause": inc.likely_cause,
        "first_seen": inc.first_seen.isoformat() if inc.first_seen else None,
        "last_seen": inc.last_seen.isoformat() if inc.last_seen else None,
        "status_reason": inc.status_reason,
        "diagnosis": {
            "summary": d.summary, "primary_cause": d.primary_cause, "confidence": d.confidence,
            "uncertainty": d.uncertainty, "missing": d.missing,
            "hypotheses": [{"cause": h.cause, "title": h.title, "verdict": h.verdict.value,
                            "explanation": h.explanation, "supporting": h.supporting,
                            "contradicting": h.contradicting, "next_check": h.next_check} for h in d.hypotheses],
        },
        "evidence": {k: {"kind": e.kind.value, "summary": e.summary, "source": e.source, "locator": e.locator,
                         "ref": str(e.ref) if e.ref else None, "excerpt": e.excerpt, "untrusted": e.untrusted,
                         "observed_at": e.observed_at.isoformat() if e.observed_at else None,
                         "from_call": e.from_call, "derived_from": list(e.derived_from)}
                     for k, e in inc.evidence.items()},
        "trace": inc.trace.to_dict(),  # type: ignore[attr-defined]
    }


def dump_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str)
