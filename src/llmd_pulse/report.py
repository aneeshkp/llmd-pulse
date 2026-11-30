"""Headless text/JSON rendering of incidents (for CI, scripts and evaluation)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .agent import Trace, evaluate_incident, incident_to_dict
from .model import Incident
from .state import ClusterState


def fmt_time(t: datetime | None) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%SZ") if t else "-"


def state_header(state: ClusterState) -> dict:
    ct = state.captured_at
    return {
        "cluster": state.cluster, "mode": state.mode, "source": state.source, "platform": state.platform,
        "platform_evidence": state.platform_evidence, "archive_format": state.archive_format,
        "captured_at": ct.value.isoformat() if ct and ct.value else None,
        "capture_time_source": ct.source if ct else None, "capture_time_confidence": ct.confidence if ct else None,
        "objects": len(state.objects), "events": len(state.events), "logs": len(state.logs), "notes": state.notes,
    }


def to_json(state: ClusterState, incidents: list[Incident], scan: Trace | None = None) -> dict:
    return {
        "source": state_header(state),
        "incidents": [incident_to_dict(i) | {"violations": [str(v) for v in evaluate_incident(i, state)]} for i in incidents],
        "scan_trace": scan.to_dict() if scan else None,
    }


def to_text(state: ClusterState, incidents: list[Incident]) -> str:
    h = state_header(state)
    out = [f"LLM-D Pulse — {h['mode']} — cluster {h['cluster']} ({h['platform']})",
           f"source: {h['source']}  format: {h['archive_format'] or '-'}",
           f"captured: {h['captured_at'] or 'unknown'} ({h['capture_time_confidence']}: {h['capture_time_source']})",
           f"data: {h['objects']} objects, {h['events']} events, {h['logs']} log tails", ""]
    if not incidents:
        out.append("No incidents detected in the available data.")
    for i in incidents:
        d = i.diagnosis
        out.append(f"[{i.severity.label.upper()}] [{i.status.value}] {i.workload} — {i.title}")
        out.append(f"  likely cause: {i.likely_cause}  (confidence {d.confidence})")
        out.append(f"  {d.summary}")
        for hyp in d.hypotheses:
            out.append(f"   - {hyp.verdict.value:9} {hyp.cause}: {hyp.explanation}")
            for eid in hyp.supporting[:4]:
                ev = i.evidence.get(eid)
                if ev:
                    out.append(f"       {eid} [{ev.kind.value}] {ev.summary}")
            if hyp.next_check and hyp.verdict.value in ("supported", "possible"):
                out.append(f"       next: {hyp.next_check}")
        for u in d.uncertainty:
            out.append(f"  uncertainty: {u}")
        for m in d.missing:
            out.append(f"  missing: {m}")
        out.append("")
    if state.notes:
        out.append("notes: " + "; ".join(state.notes))
    return "\n".join(out)


def write_traces(trace_dir: str | Path, state: ClusterState, incidents: list[Incident], scan: Trace | None) -> Path:
    d = Path(trace_dir)
    d.mkdir(parents=True, exist_ok=True)
    cap = state.captured_at.value if state.captured_at and state.captured_at.value else None
    stamp = f"captured-{cap:%Y%m%dT%H%M%S}" if cap else "captured-unknown"
    base = f"trace-{state.cluster}-{stamp}-run-{datetime.now():%Y%m%dT%H%M%S}"
    f = d / f"{base}.json"
    n = 1
    while f.exists():
        n += 1
        f = d / f"{base}-{n}.json"
    f.write_text(json.dumps(to_json(state, incidents, scan), indent=2, default=str))
    return f
