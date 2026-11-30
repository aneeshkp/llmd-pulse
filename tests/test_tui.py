"""TUI behaviour with Textual's headless pilot."""

from __future__ import annotations

from llmd_pulse.offline.timeline import build_timeline
from llmd_pulse.tui.app import PulseApp
from llmd_pulse.tui.render import timeline_text
from llmd_pulse.tui.sources import OfflineSource
from textual.widgets import DataTable, Static

from conftest import SAMPLES, fixture_path


def _app(paths):
    return PulseApp(OfflineSource(build_timeline([str(p) for p in paths])))


async def test_selection_synchronises_panes():
    app = _app([next((SAMPLES / "demo-cluster").iterdir())])
    async with app.run_test(size=(170, 50)) as pilot:
        await pilot.pause()
        first = app.selected_key
        explain_before = str(app.query_one("#explain", Static).render())
        await pilot.press("down")
        await pilot.pause()
        assert app.selected_key != first
        assert str(app.query_one("#explain", Static).render()) != explain_before
        inc = next(i for i in app.rows if i.key == app.selected_key)
        events = app.query_one("#events", DataTable)
        assert events.row_count >= 1
        assert inc.workload.name in str(app.query_one("#explain", Static).render()) or inc.title


async def test_filter_severity_zoom_compact_and_trace():
    app = _app([next((SAMPLES / "demo-cluster").iterdir())])
    async with app.run_test(size=(170, 50)) as pilot:
        await pilot.pause()
        table = app.query_one("#incidents", DataTable)
        total = table.row_count
        await pilot.press("slash", *"granite", "enter")
        await pilot.pause()
        assert table.row_count == 1
        await pilot.press("escape")
        await pilot.pause()
        assert table.row_count == total
        await pilot.press("z")
        assert app.screen.maximized is not None
        await pilot.press("escape")
        assert app.screen.maximized is None
        await pilot.press("c", "3")
        await pilot.pause()
        assert app.query_one("#main").has_class("compact")
        assert app.query_one("#events").has_class("active")
        await pilot.press("t")
        await pilot.pause()
        assert "Agent trace" in str(app.query_one("#explain", Static).render())


async def test_compact_layout_on_narrow_terminal():
    app = _app([next((SAMPLES / "demo-cluster").iterdir())])
    async with app.run_test(size=(90, 40)) as pilot:
        await pilot.pause()
        assert app.query_one("#main").has_class("compact")


async def test_replay_controls_step_through_snapshots():
    paths = sorted((SAMPLES / "replay").iterdir())
    app = _app(paths)
    async with app.run_test(size=(170, 50)) as pilot:
        await pilot.pause()
        assert app.source.index == 2
        await pilot.press("[")
        await pilot.pause()
        assert app.source.index == 1
        await pilot.press("]", "]")
        await pilot.pause()
        assert app.source.index == 2


async def test_untrusted_markup_is_rendered_literally():
    app = _app([fixture_path("malicious-log")])
    async with app.run_test(size=(170, 50)) as pilot:
        await pilot.pause()
        logs = str(app.query_one("#logs", Static).render())
        assert "[link=https://evil.example/steal]" in logs  # shown as text, not turned into a link
        assert "\x1b" not in logs


def test_timeline_states_missing_metrics_and_events():
    tl = build_timeline([str(fixture_path("gpu-incomplete"))])
    s = tl.snapshots[0]
    text = timeline_text(s.state, s.incidents[0], 100).plain
    assert "Metrics: not present in this archive" in text
    assert "FailedScheduling" in text
