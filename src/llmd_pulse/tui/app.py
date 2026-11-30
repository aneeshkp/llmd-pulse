"""LLM-D Pulse terminal UI."""

from __future__ import annotations

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, VerticalScroll
from textual.widgets import DataTable, Footer, Header, Input, Static

from ..model import Incident, Severity, Status
from ..sanitize import clean
from .render import (
    SEV_STYLE, STATUS_STYLE, cited_event_keys, explanation, hhmm, logs_text, related_events, t, timeline_renderable,
)

DETAILS = ["timeline-pane", "events", "logs-pane", "explain-pane"]
SEV_FILTERS = [None, Severity.WARNING, Severity.CRITICAL]


class PulseApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "LLM-D Pulse"
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("/", "filter", "Filter"),
        Binding("s", "severity", "Severity"),
        Binding("a", "toggle_resolved", "Active only"),
        Binding("z", "zoom", "Zoom pane"),
        Binding("c", "compact", "Compact"),
        Binding("t", "trace", "Trace"),
        Binding("[", "snapshot(-1)", "Prev snap", show=False),
        Binding("]", "snapshot(1)", "Next snap", show=False),
        Binding("p", "play", "Replay"),
        Binding("r", "refresh", "Refresh"),
        Binding("1", "pane('incidents')", "Incidents", show=False),
        Binding("2", "pane('timeline-pane')", "Timeline", show=False),
        Binding("3", "pane('events')", "Events", show=False),
        Binding("4", "pane('logs-pane')", "Logs", show=False),
        Binding("5", "pane('explain-pane')", "Explain", show=False),
        Binding("escape", "escape", "Back", show=False),
    ]

    def __init__(self, source, compact: bool | None = None):
        super().__init__()
        self.source = source
        self.force_compact = compact
        self.sev_filter: Severity | None = None
        self.active_only = False
        self.text_filter = ""
        self.show_trace = False
        self.selected_key: str | None = None
        self.rows: list[Incident] = []
        self.seen_version = -1
        self.playing = False
        self.active_detail = "explain-pane"

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(id="status")
        yield Input(placeholder="filter: text in severity/cluster/namespace/workload/cause (Enter to apply, Esc to clear)", id="filter")
        with Grid(id="main"):
            yield DataTable(id="incidents", classes="pane", cursor_type="row", zebra_stripes=True)
            with VerticalScroll(id="timeline-pane", classes="pane detail"):
                yield Static(id="timeline")
            with VerticalScroll(id="explain-pane", classes="pane detail active"):
                yield Static(id="explain")
            yield DataTable(id="events", classes="pane detail", cursor_type="row")
            with VerticalScroll(id="logs-pane", classes="pane detail"):
                yield Static(id="logs")
        yield Footer()

    def on_mount(self) -> None:
        titles = {"incidents": "1 Incidents", "timeline-pane": "2 Signals / timeline", "events": "3 Kubernetes Events",
                  "logs-pane": "4 Logs (bounded)", "explain-pane": "5 Explanation"}
        for wid, title in titles.items():
            self.query_one(f"#{wid}").border_title = title
        inc = self.query_one("#incidents", DataTable)
        inc.add_columns("Sev", "Status", "Cluster", "Namespace", "Workload", "Likely cause", "Last seen")
        ev = self.query_one("#events", DataTable)
        ev.add_columns("", "Last", "Type", "Reason", "Count", "Message", "Object")
        if hasattr(self.source, "start"):
            self.source.start()
        self.set_interval(1.0, self._poll)
        self._apply_layout(self.size.width)
        self._reload()
        inc.focus()

    def _apply_layout(self, width: int) -> None:
        compact = self.force_compact if self.force_compact is not None else width < 110
        self.query_one("#main").set_class(compact, "compact")

    # -- data -------------------------------------------------------------------
    def _poll(self) -> None:
        if self.source.version != self.seen_version:
            self._reload()
        self._status()

    def _filtered(self, incidents: list[Incident]) -> list[Incident]:
        out = []
        f = self.text_filter.lower()
        for i in incidents:
            if self.sev_filter is not None and i.severity < self.sev_filter:
                continue
            if self.active_only and i.status not in (Status.ACTIVE, Status.STALE):
                continue
            hay = " ".join([i.severity.label, i.status.value, i.cluster, i.namespace, str(i.workload), i.likely_cause, i.title]).lower()
            if f and f not in hay:
                continue
            out.append(i)
        return out

    def _reload(self) -> None:
        self.seen_version = self.source.version
        state, incidents = self.source.current()
        self.rows = self._filtered(incidents)
        table = self.query_one("#incidents", DataTable)
        table.clear()
        for i in self.rows:
            table.add_row(
                t(i.severity.label, SEV_STYLE[i.severity]), t(i.status.value, STATUS_STYLE[i.status]),
                t(i.cluster, max_len=30), t(i.namespace, max_len=30), t(f"{i.workload.kind}/{i.workload.name}", max_len=50),
                t(i.likely_cause, max_len=70), t(hhmm(i.last_seen)), key=i.key)
        keys = [i.key for i in self.rows]
        if self.rows:
            idx = keys.index(self.selected_key) if self.selected_key in keys else 0
            table.move_cursor(row=idx)
            self._show(self.rows[idx])
        else:
            self.selected_key = None
            self._show(None)
        self._status()

    def _status(self) -> None:
        state, incidents = self.source.current()
        ct = state.captured_at
        parts = [f"{self.source.mode}", f"cluster {clean(state.cluster, 40)}", f"platform {state.platform}"]
        if state.archive_format:
            parts.append(clean(state.archive_format, 50))
        if ct and ct.value:
            parts.append(f"{'updated' if self.source.mode == 'live' else 'captured'} {ct.value:%Y-%m-%d %H:%M:%SZ} ({ct.confidence})")
        elif self.source.mode == "offline":
            parts.append("capture time unknown")
        if self.source.snapshot_count > 1:
            parts.append(f"snapshot {self.source.index + 1}/{self.source.snapshot_count}{' ▶' if self.playing else ''}")
        n_act = sum(1 for i in incidents if i.status == Status.ACTIVE)
        parts.append(f"{n_act} active / {len(incidents)} incidents, showing {len(self.rows)}")
        if self.sev_filter is not None:
            parts.append(f"severity ≥ {self.sev_filter.label}")
        if self.active_only:
            parts.append("active only")
        if self.text_filter:
            parts.append(f"filter '{clean(self.text_filter, 30)}'")
        health = self.source.health_text()
        if health:
            parts.append(health)
        self.query_one("#status", Static).update(Text(" · ".join(parts)))

    def _show(self, inc: Incident | None) -> None:
        state, _ = self.source.current()
        ev_table = self.query_one("#events", DataTable)
        ev_table.clear()
        if inc is None:
            msg = Text("No incidents match." if self.source.current()[1] else "No incidents detected in the available data.")
            for wid in ("#timeline", "#logs", "#explain"):
                self.query_one(wid, Static).update(msg)
            return
        self.selected_key = inc.key
        self._render_timeline(state, inc)
        cited = cited_event_keys(inc)
        evs = related_events(state, inc)
        for e in evs[:200]:
            ev_table.add_row(
                Text("★" if e.key in cited else ("✝" if e.expired else ""), style="yellow"),
                t(hhmm(e.last)), t(e.type, "yellow" if e.type == "Warning" else ""), t(e.reason), t(str(e.count)),
                t(e.message + (" (expired)" if e.expired else ""), max_len=160),
                t(f"{e.involved.kind}/{e.involved.name}", max_len=50))
        if not evs:
            ev_table.add_row(Text(""), Text("-"), Text(""), Text("no Events"), Text(""),
                             Text("No Events for this workload in the data (expired or not collected).", style="magenta"), Text(""))
        self.query_one("#logs", Static).update(logs_text(state, inc))
        self.query_one("#explain", Static).update(explanation(inc, self.show_trace))

    def _render_timeline(self, state, inc: Incident) -> None:
        pane = self.query_one("#timeline-pane")
        # inner width minus the vertical scrollbar; plot rows are cropped, never wrapped
        width = pane.scrollable_content_region.width - pane.styles.scrollbar_size_vertical - 1
        tl = getattr(self.source, "timeline", None)
        self.query_one("#timeline", Static).update(
            timeline_renderable(state, inc, width if width > 20 else 60, tl, self.source.index, self.source.mode == "live"))

    def on_resize(self, event) -> None:
        self._apply_layout(event.size.width)
        inc = next((i for i in self.rows if i.key == self.selected_key), None)
        if inc:
            self.call_after_refresh(lambda: self._render_timeline(self.source.current()[0], inc))

    # -- events -----------------------------------------------------------------
    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "incidents" or event.row_key is None:
            return
        inc = next((i for i in self.rows if i.key == event.row_key.value), None)
        if inc and inc.key != self.selected_key:
            self._show(inc)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.text_filter = event.value.strip()
        event.input.remove_class("visible")
        self._reload()
        self.query_one("#incidents").focus()

    # -- actions ----------------------------------------------------------------
    def action_filter(self) -> None:
        f = self.query_one("#filter", Input)
        f.add_class("visible")
        f.value = self.text_filter
        f.focus()

    def action_escape(self) -> None:
        f = self.query_one("#filter", Input)
        if f.has_class("visible"):
            f.remove_class("visible")
            self.text_filter = ""
            self._reload()
            self.query_one("#incidents").focus()
        elif self.screen.maximized is not None:
            self.screen.minimize()
        elif self.text_filter:
            self.text_filter = ""
            self._reload()

    def action_severity(self) -> None:
        i = SEV_FILTERS.index(self.sev_filter)
        self.sev_filter = SEV_FILTERS[(i + 1) % len(SEV_FILTERS)]
        self._reload()

    def action_toggle_resolved(self) -> None:
        self.active_only = not self.active_only
        self._reload()

    def action_zoom(self) -> None:
        if self.screen.maximized is not None:
            self.screen.minimize()
            return
        w = self.focused
        while w is not None and "pane" not in w.classes:
            w = w.parent
        if w is not None:
            self.screen.maximize(w, container=False)

    def action_compact(self) -> None:
        main = self.query_one("#main")
        self.force_compact = not main.has_class("compact")
        self._apply_layout(self.size.width)

    def action_pane(self, wid: str) -> None:
        if wid in DETAILS:
            self.active_detail = wid
            for d in DETAILS:
                self.query_one(f"#{d}").set_class(d == wid, "active")
        self.query_one(f"#{wid}").focus()

    def action_trace(self) -> None:
        self.show_trace = not self.show_trace
        inc = next((i for i in self.rows if i.key == self.selected_key), None)
        if inc:
            self.query_one("#explain", Static).update(explanation(inc, self.show_trace))

    def action_snapshot(self, delta: int) -> None:
        if self.source.select(self.source.index + delta):
            self._reload()

    def action_play(self) -> None:
        if self.source.snapshot_count <= 1:
            self.notify("Replay needs more than one archive (pass several paths to `offline`).")
            return
        self.playing = not self.playing
        if self.playing:
            if self.source.index >= self.source.snapshot_count - 1:
                self.source.select(0)
                self._reload()
            self._play_timer = self.set_interval(2.0, self._step)
        elif getattr(self, "_play_timer", None):
            self._play_timer.stop()

    def _step(self) -> None:
        if not self.source.select(self.source.index + 1):
            self.playing = False
            self._play_timer.stop()
        self._reload()

    def action_refresh(self) -> None:
        self.source.refresh()
        self.notify("Reconciling…" if self.source.mode == "live" else "Offline data is a fixed snapshot.")

    def on_unmount(self) -> None:
        self.source.stop()
