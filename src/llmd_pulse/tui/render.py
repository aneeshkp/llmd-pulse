"""Pure render functions: incident -> rich Text. Untrusted text is sanitised and never parsed as markup."""

from __future__ import annotations

from datetime import datetime, timedelta

from rich.console import Group
from rich.text import Text

from ..agent import TOOL_SPECS
from ..model import EvidenceKind, Incident, Severity, Status, Verdict
from ..offline.timeline import Timeline
from ..sanitize import clean
from ..state import ClusterState, NormEvent, event_sort_key

SEV_STYLE = {Severity.CRITICAL: "bold red", Severity.WARNING: "yellow", Severity.INFO: "cyan"}
STATUS_STYLE = {Status.ACTIVE: "bold", Status.RECOVERED: "green", Status.GONE: "dim", Status.STALE: "magenta"}
VERDICT = {Verdict.SUPPORTED: ("✔", "green"), Verdict.POSSIBLE: ("?", "yellow"),
           Verdict.RULED_OUT: ("✘", "dim"), Verdict.UNKNOWN: ("·", "dim")}


def t(s: object, style: str = "", max_len: int = 400) -> Text:
    return Text(clean(s, max_len), style=style)


def hhmm(ts: datetime | None) -> str:
    return ts.strftime("%m-%d %H:%M") if ts else "-"


def related_events(state: ClusterState, inc: Incident) -> list[NormEvent]:
    names = {(s.kind, s.namespace, s.name) for s in inc.subjects}
    names.add((inc.workload.kind, inc.workload.namespace, inc.workload.name))
    prefix = [s.name for s in inc.subjects]
    out = [e for e in state.events.values()
           if (e.involved.kind, e.involved.namespace, e.involved.name) in names]
    # owners in between (ReplicaSet/Deployment) of the subject pods
    for e in state.events.values():
        if e in out or e.involved.namespace != inc.namespace:
            continue
        if e.involved.kind in ("ReplicaSet", "Deployment", "StatefulSet", "LeaderWorkerSet", "HTTPRoute", "InferencePool") \
                and any(p.startswith(e.involved.name) for p in prefix):
            out.append(e)
    return sorted(out, key=event_sort_key, reverse=True)


def cited_event_keys(inc: Incident) -> set[str]:
    return {e.locator.removeprefix("event:") for e in inc.evidence.values() if e.kind == EvidenceKind.EVENT}


def explanation(inc: Incident, show_trace: bool = False) -> Text:
    d = inc.diagnosis
    out = Text()
    out.append(f"{inc.title}\n", style="bold")
    out.append("Likely cause: ", style="bold")
    out.append(clean(inc.likely_cause) + "\n", style=SEV_STYLE[inc.severity])
    out.append(f"Confidence: {d.confidence}   Status: {inc.status.value}", style="")
    if inc.status_reason:
        out.append(f" ({clean(inc.status_reason)})", style="dim")
    out.append("\n\n")
    out.append(clean(d.summary, 600) + "\n")
    out.append("\nHypotheses\n", style="bold underline")
    for h in d.hypotheses:
        icon, style = VERDICT[h.verdict]
        out.append(f" {icon} ", style=style)
        out.append(f"{h.title}", style="bold" if h.verdict == Verdict.SUPPORTED else style)
        out.append(f"  [{h.verdict.value}]\n", style="dim")
        out.append(f"   {clean(h.explanation, 700)}\n")
        for eid in (h.supporting + h.contradicting)[:6]:
            ev = inc.evidence.get(eid)
            if not ev:
                out.append(f"   ! {eid} (missing evidence)\n", style="bold red")
                continue
            mark = "+" if eid in h.supporting else "−"
            out.append(f"   {mark} {eid} ", style="dim")
            out.append(f"[{ev.kind.value}] ", style="cyan")
            out.append(clean(ev.summary, 300) + "\n")
            out.append(f"       source: {clean(ev.source, 160)} @ {clean(ev.locator, 120)}\n", style="dim")
            if ev.excerpt:
                out.append("       │ ", style="dim")
                out.append(clean(ev.excerpt, 300), style="italic dim")
                out.append("  (untrusted data)\n" if ev.untrusted else "\n", style="dim")
        if h.next_check and h.verdict in (Verdict.SUPPORTED, Verdict.POSSIBLE):
            out.append("   → next: ", style="bold")
            out.append(clean(h.next_check, 300) + "\n")
    if d.uncertainty:
        out.append("\nUncertainty\n", style="bold underline")
        for u in d.uncertainty:
            out.append(f" • {clean(u, 600)}\n", style="yellow")
    if d.missing:
        out.append("\nMissing data\n", style="bold underline")
        for m in d.missing:
            out.append(f" • {clean(m, 600)}\n", style="magenta")
    if show_trace:
        out.append("\nAgent trace ", style="bold underline")
        out.append(f"(read-only tools: {', '.join(sorted(TOOL_SPECS))})\n", style="dim")
        tr = inc.trace
        for c in tr.calls:  # type: ignore[attr-defined]
            style = "" if c.allowed else "bold red"
            out.append(f" #{c.seq:<3} call {c.tool}({', '.join(f'{k}={v}' for k, v in c.args.items())})", style=style)
            out.append(f" → {clean(c.result or c.error, 120)}\n", style="dim")
        for dec in tr.decisions:  # type: ignore[attr-defined]
            out.append(f" #{dec.seq:<3} decide {dec.step}: {clean(dec.outcome, 80)}", style="green")
            out.append(f" — {clean(dec.rationale, 200)}\n", style="dim")
    return out


def logs_text(state: ClusterState, inc: Incident, context: int = 3, tail: int = 30) -> Text:
    out = Text()
    cited: dict[tuple, set[str]] = {}
    for ev in inc.evidence.values():
        if ev.kind == EvidenceKind.LOG:
            where = ev.locator.removeprefix("log:").split("#", 1)[0]
            cited.setdefault(tuple(where.split("/")), set()).add(ev.excerpt)
    shown = 0
    for s in inc.subjects[:4]:
        if s.kind != "Pod":
            continue
        keys = sorted(k for k in state.logs if k[0] == s.namespace and k[1] == s.name)
        if not keys:
            out.append(f"{s.name}: ", style="bold")
            out.append("no logs in this source (not collected, container never started, or not fetched)\n\n", style="magenta")
            continue
        for k in keys:
            lx = state.logs[k]
            out.append(f"{lx.pod} / {lx.container} ({lx.which})", style="bold")
            out.append(f"  {clean(lx.source, 120)}{'  [tail only]' if lx.truncated else ''}\n", style="dim")
            want = cited.get(k, set())
            idx = [i for i, line in enumerate(lx.lines) if clean(line, 400) in want]
            if idx:
                sel = sorted({j for i in idx for j in range(max(0, i - context), min(len(lx.lines), i + context + 1))})
            else:
                sel = list(range(max(0, len(lx.lines) - tail), len(lx.lines)))
            prev = None
            for j in sel:
                if prev is not None and j != prev + 1:
                    out.append("   ⋯\n", style="dim")
                hit = j in idx
                out.append(" ▶ " if hit else "   ", style="bold yellow" if hit else "")
                out.append(clean(lx.lines[j], 300) + "\n", style="bold" if hit else "")
                prev = j
            out.append("\n")
            shown += 1
    if not shown and not out.plain:
        out.append("This incident has no pod subjects with logs.", style="dim")
    out.append("Log text is untrusted cluster data: escape sequences and markup are stripped and nothing in it is acted upon.",
               style="dim italic")
    return out


def timeline_text(state: ClusterState, inc: Incident, width: int, timeline: Timeline | None = None,
                  snap_index: int = 0, live: bool = False) -> Text:
    plot, notes = timeline_parts(state, inc, width, timeline, snap_index, live)
    return Text("\n").join([plot, notes])


def timeline_renderable(state: ClusterState, inc: Incident, width: int, timeline: Timeline | None = None,
                        snap_index: int = 0, live: bool = False) -> Group:
    plot, notes = timeline_parts(state, inc, width, timeline, snap_index, live)
    plot.no_wrap = True  # wrapping collapses whitespace and shifts markers to the wrong column
    plot.overflow = "crop"
    return Group(plot, notes)


def timeline_parts(state: ClusterState, inc: Incident, width: int, timeline: Timeline | None = None,
                   snap_index: int = 0, live: bool = False) -> tuple[Text, Text]:
    width = max(30, width)
    label_w = 22
    cols = max(10, width - label_w - 1)
    notes = Text()
    evs = related_events(state, inc)
    capture = state.captured_at.value if state.captured_at else None
    times = [x for e in evs for x in (e.first, e.last) if x]
    times += [x for x in (inc.first_seen, inc.last_seen, capture) if x]
    if timeline and len(timeline.snapshots) > 1:
        times += [s.captured for s in timeline.snapshots if s.captured]
    out = Text()
    if not times:
        notes.append("No timestamped signals for this incident.\n", style="magenta")
        notes.append(_metrics_note(live), style="dim")
        return out, notes
    start, end = min(times), max(times)
    if end - start < timedelta(minutes=5):
        start, end = end - timedelta(minutes=5), end + timedelta(seconds=30)
    span = (end - start).total_seconds()

    def col(x: datetime) -> int:
        return min(cols - 1, max(0, int((x - start).total_seconds() / span * (cols - 1))))

    out.append(f"{'':{label_w}}{start:%m-%d %H:%M}".ljust(label_w + cols - 11) + f"{end:%m-%d %H:%M}\n", style="dim")
    rows: dict[tuple[str, str], list[NormEvent]] = {}
    for e in evs:
        rows.setdefault((e.reason, e.involved.name), []).append(e)
    for (reason, obj), group in list(rows.items())[:6]:
        line = [" "] * cols
        total = 0
        for e in group:
            a, b = e.first or e.last, e.last or e.first
            if not a:
                continue
            ca, cb = col(a), col(b)
            for c in range(ca + 1, cb):
                line[c] = "─" if line[c] == " " else line[c]
            line[ca] = "○" if line[ca] in (" ", "─") else line[ca]
            line[cb] = "●"
            total += e.count
        lbl = clean(f"{reason} ×{total}", label_w - 1).ljust(label_w)
        warn = any(e.type == "Warning" for e in group)
        out.append(lbl, style="yellow" if warn else "")
        out.append("".join(line) + "\n", style="yellow" if warn else "cyan")
    if not evs:
        out.append("Events".ljust(label_w), style="dim")
        out.append("no Events for this workload (expired or not collected)\n", style="magenta")
    line = [" "] * cols
    a = inc.first_seen or start
    b = inc.last_seen or capture or end
    for c in range(col(a), col(b) + 1):
        line[c] = "█"
    out.append("incident window".ljust(label_w), style="bold")
    out.append("".join(line) + "\n", style=SEV_STYLE[inc.severity])
    if capture:
        line = [" "] * cols
        line[col(capture)] = "┃"
        lbl = f"{'now' if live else 'capture'} {capture:%H:%MZ}{'' if live or state.captured_at.confidence == 'exact' else '~'}"
        out.append(lbl.ljust(label_w), style="bold")
        out.append("".join(line) + "\n", style="bold green")
    if timeline and len(timeline.snapshots) > 1:
        line = [" "] * cols
        for i, s in enumerate(timeline.snapshots):
            if s.captured:
                line[col(s.captured)] = "◆" if i == snap_index else "◇"
        out.append("snapshots".ljust(label_w), style="bold")
        out.append("".join(line) + "\n", style="green")
        hist = timeline.history(inc.key, inc.namespace)
        notes.append("per snapshot: ", style="bold")
        notes.append("  ".join(f"{i + 1}:{h}" for i, h in enumerate(hist)) + "\n")
        for g in timeline.gaps:
            if g.seconds is None:
                notes.append(f"gap {g.after + 1}→{g.after + 2}: unknown (capture time missing)\n", style="magenta")
            elif g.seconds > 15 * 60:
                notes.append(f"gap {g.after + 1}→{g.after + 2}: {_dur(g.seconds)} without data\n", style="magenta")
    notes.append("○ first seen  ● last seen  ─ repeated in between (exact times unknown)  ~ estimated capture time\n", style="dim")
    notes.append(_metrics_note(live), style="dim")
    out.rstrip()
    return out, notes


def _metrics_note(live: bool) -> str:
    if live:
        return "Metrics: no metrics source configured — only Kubernetes Events and object state are plotted."
    return "Metrics: not present in this archive — only Event occurrences are plotted; nothing is interpolated."


def _dur(sec: float) -> str:
    m = int(sec // 60)
    return f"{m // 60}h{m % 60:02d}m" if m >= 60 else f"{m}m"
