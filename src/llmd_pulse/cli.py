"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import InvestigationAgent
from .config import Config


def _samples_dir() -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent.parent.parent / "samples", Path.cwd() / "samples"]:
        if p.is_dir():
            return p
    raise SystemExit("samples/ not found; run from the repository checkout (or `python scripts/make_fixtures.py`)")


def _offline(paths: list[str], args) -> int:
    from .offline.loader import ArchiveError
    from .offline.timeline import build_timeline
    from .report import to_json, to_text, write_traces

    try:
        tl = build_timeline(paths, cluster=args.cluster)
    except ArchiveError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except PermissionError as e:
        print(f"error: cannot read {e.filename}: permission denied"
              " (in a container on an SELinux host, mount with ':z' or use --security-opt label=disable)", file=sys.stderr)
        return 2
    if args.trace_dir:
        for s in tl.snapshots:
            print(f"trace written: {write_traces(args.trace_dir, s.state, s.incidents, s.scan)}", file=sys.stderr)
    if args.json or args.no_tui:
        if args.json:
            print(json.dumps({"snapshots": [to_json(s.state, s.incidents, s.scan) for s in tl.snapshots],
                              "gaps": [{"after": g.after, "seconds": g.seconds} for g in tl.gaps],
                              "notes": tl.notes}, indent=2, default=str))
        else:
            for i, s in enumerate(tl.snapshots):
                if len(tl.snapshots) > 1:
                    print(f"=== snapshot {i + 1}/{len(tl.snapshots)}: {s.path}")
                print(to_text(s.state, s.incidents))
            for n in tl.notes:
                print(f"note: {n}")
        return 0
    from .tui.app import PulseApp
    from .tui.sources import OfflineSource

    PulseApp(OfflineSource(tl), compact=args.compact).run()
    return 0


def _live(args) -> int:
    cfg = Config.load(args.config)
    from .live.engine import LiveEngine
    from .live.kube import KubeApi
    from .report import to_json, to_text, write_traces

    context = args.context or cfg.context
    api = KubeApi(context=context, kubeconfig=args.kubeconfig or cfg.kubeconfig)
    cluster = args.cluster or cfg.cluster_name or api.context_name(context)
    engine = LiveEngine(api, cluster, args.namespace or cfg.namespaces or None,
                        reconcile_interval=cfg.reconcile_interval_seconds, watch_timeout=cfg.watch_timeout_seconds,
                        stale_after=cfg.stale_after_seconds, log_tail_lines=cfg.log_tail_lines,
                        log_limit_bytes=cfg.log_limit_bytes)
    trace_dir = args.trace_dir or cfg.trace_dir
    if args.once:
        engine.reconcile_all()
        engine.evaluate()
        engine.refresh_logs()
        incidents = engine.evaluate()
        if trace_dir:
            print(f"trace written: {write_traces(trace_dir, engine.state, incidents, None)}", file=sys.stderr)
        from .state import EVENT, NODE, POD

        down = sorted(f"{gk[1]}{'/' + ns if ns else ''}" for (gk, ns), h in engine.health.items()
                      if gk in (POD, NODE, EVENT) and not h.connected)
        if args.json:
            out = to_json(engine.state, incidents)
            out["unreachable_sources"] = down
            print(json.dumps(out, indent=2, default=str))
        else:
            print(to_text(engine.state, incidents))
            for (gk, ns), h in sorted(engine.health.items(), key=lambda x: (x[0][0][1], x[0][1] or "")):
                if h.coverage in ("forbidden", "not_installed") or not h.connected:
                    kind = f"{gk[1]}.{gk[0]}" if gk[0] else gk[1]
                    print(f"source {kind}{'/' + ns if ns else ''}: {h.coverage} {h.last_error}")
        if down:
            print(f"WARNING: could not read {', '.join(down)} from the cluster; results are incomplete "
                  "and 'no incidents' does not mean healthy.", file=sys.stderr)
            return 3
        return 0
    from .tui.app import PulseApp
    from .tui.sources import LiveSource

    PulseApp(LiveSource(engine), compact=args.compact).run()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="llmd-pulse", description="Read-only investigator for llm-d deployments.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--cluster", help="cluster label to display")
        p.add_argument("--no-tui", action="store_true", help="print a text report instead of the TUI")
        p.add_argument("--json", action="store_true", help="print incidents, evidence and agent traces as JSON")
        p.add_argument("--trace-dir", help="write agent tool calls and decisions as JSON files here")
        p.add_argument("--compact", action="store_true", default=None, help="force the compact layout")

    po = sub.add_parser("offline", help="investigate must-gather archives (directories or .tar.gz); several = timeline")
    po.add_argument("paths", nargs="+")
    common(po)

    pl = sub.add_parser("live", help="watch a cluster (read-only)")
    pl.add_argument("--context", help="kubeconfig context")
    pl.add_argument("--kubeconfig")
    pl.add_argument("-n", "--namespace", action="append", help="namespace to watch (repeatable; default all)")
    pl.add_argument("--config", help="YAML config file (see examples/config.yaml)")
    pl.add_argument("--once", action="store_true", help="list once, diagnose, print and exit")
    common(pl)

    pd = sub.add_parser("demo", help="open the bundled synthetic sample archive (or --replay for the 3-snapshot series)")
    pd.add_argument("--replay", action="store_true")
    common(pd)

    args = ap.parse_args(argv)
    if args.cmd == "offline":
        return _offline(args.paths, args)
    if args.cmd == "live":
        return _live(args)
    s = _samples_dir()
    paths = sorted(str(p) for p in (s / "replay").iterdir()) if args.replay else [str(next((s / "demo-cluster").iterdir()))]
    return _offline(paths, args)


if __name__ == "__main__":
    sys.exit(main())
