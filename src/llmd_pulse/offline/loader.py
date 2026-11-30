"""Parse must-gather archives into ClusterState.

Supported layouts (inspected from red-hat-data-services/must-gather and real archives):

* RHOAI xKS collector (collection-scripts/llm-d/xks_util.sh ``kubectl_inspect``):
  ``namespaces/<ns>/<group>/<plural>.yaml`` lists, ``namespaces/<ns>/<plural.group>/<plural.group>.yaml``
  (run_k8sgather), ``namespaces/<ns>/pods/<pod>/<container>/logs/{current,previous}.log``,
  ``cluster-scoped-resources/{nodes/<node>.yaml,core/nodes.yaml,api-resources.txt,cluster-info.txt}``.
  Note: auto_discover takes the APIVERSION column with awk $3, so kinds without
  short names land in ``core/``. Objects are therefore indexed by their own
  apiVersion/kind, never by path.
* OpenShift ``oc adm must-gather`` / ``oc adm inspect``: ``must-gather.local.N/<image>/...``
  with ``timestamp``/``version`` files and logs at ``pods/<pod>/<c>/<c>/logs/current.log``.

Secrets and ConfigMaps are never parsed. Nothing here touches the network.
"""

from __future__ import annotations

import os
import re
import tarfile
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import yaml

from ..k8s import api_group, meta, parse_time
from ..model import CaptureTime
from ..platform import detect_platform
from ..state import NODE, ClusterState, Coverage, LogExcerpt, iter_items, normalise_event

try:
    _Loader = yaml.CSafeLoader  # type: ignore[attr-defined]
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
LOG_TAIL_BYTES = 256 * 1024
LOG_TAIL_LINES = 400
SKIP_FILES = {"secrets.yaml", "configmaps.yaml"}
# helm/: `helm get values|manifest` output (collect_helm_releases in newer collectors). These are
# desired manifests, not live state, and may embed Secrets, so they are never ingested as objects.
SKIP_DIRS = {"secrets", "configmaps", "secrets.core", "configmaps.core", "helm"}
_EPOCH_DIR = re.compile(r"(?:^|[.\-_])(1[5-9]\d{8}|2\d{9})$")


class ArchiveError(Exception):
    pass


@contextmanager
def open_source(path: str | Path) -> Iterator[Path]:
    p = Path(path).expanduser()
    if p.is_dir():
        yield p
        return
    if not p.is_file():
        raise ArchiveError(f"{p} does not exist")
    if not tarfile.is_tarfile(p):
        raise ArchiveError(f"{p} is neither a directory nor a tar archive")
    with tempfile.TemporaryDirectory(prefix="llmd-pulse-") as tmp:
        with tarfile.open(p) as tf:
            total = 0
            members = []
            for m in tf.getmembers():
                if not (m.isfile() or m.isdir()):
                    continue  # no links, devices or fifos
                total += m.size
                if total > MAX_ARCHIVE_BYTES:
                    raise ArchiveError(f"{p} expands beyond {MAX_ARCHIVE_BYTES} bytes")
                members.append(m)
            tf.extractall(tmp, members=members, filter="data")  # rejects absolute paths and traversal
        yield Path(tmp)


def find_roots(base: Path, max_depth: int = 4) -> list[Path]:
    roots: list[Path] = []

    def walk(d: Path, depth: int) -> None:
        try:
            names = {e.name for e in os.scandir(d) if e.is_dir(follow_symlinks=False)}
        except OSError:
            return
        if "namespaces" in names or "cluster-scoped-resources" in names:
            roots.append(d)
            return
        if depth >= max_depth:
            return
        for n in sorted(names):
            if not n.startswith("."):
                walk(d / n, depth + 1)

    walk(base, 0)
    return roots


def _read_head(p: Path, n: int = 512) -> str:
    try:
        with open(p, "rb") as f:
            return f.read(n).decode("utf-8", "replace")
    except OSError:
        return ""


def detect_format(roots: list[Path]) -> str:
    for r in roots:
        for cand in (r / "version", r.parent / "version"):
            head = _read_head(cand).strip().splitlines()
            if head and head[0].strip() == "openshift/must-gather":
                return "openshift-must-gather"
            if head and head[0].strip() == "red-hat-data-services/must-gather":
                return "rhoai-must-gather (OpenShift, oc adm inspect layout)"
        if (r / "timestamp").exists() or (r.parent / "timestamp").exists():
            return "openshift-must-gather (oc adm inspect layout)"
    for r in roots:
        if (r / "cluster-scoped-resources" / "api-resources.txt").exists():
            return "rhoai-xks-must-gather (kubectl_inspect layout)"
    return "unknown kubectl/oc dump layout"


def parse_api_resources(path: Path) -> dict[str, list[tuple[str, str, bool]]]:
    """plural -> [(group, kind, namespaced)] from `kubectl api-resources` output."""
    out: dict[str, list[tuple[str, str, bool]]] = {}
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return out
    if not lines or "APIVERSION" not in lines[0]:
        return out
    hdr = lines[0]
    cols = [hdr.index(c) for c in ("NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND")]
    for line in lines[1:]:
        if not line.strip():
            continue
        f = [line[cols[i]:cols[i + 1]].strip() if i + 1 < len(cols) else line[cols[i]:].strip() for i in range(len(cols))]
        name, _, apiv, nsd, kind = f
        if not name or not kind:
            continue
        out.setdefault(name, []).append((api_group(apiv), kind, nsd == "true"))
    return out


def _gk_from_path(p: Path, api: dict[str, list[tuple[str, str, bool]]]) -> tuple[str, str] | None:
    stem = p.name.rsplit(".yaml", 1)[0]
    parent = p.parent.name
    plural, _, group = stem.partition(".")
    cands = api.get(plural, [])
    if group:
        for g, k, _ in cands:
            if g == group:
                return (g, k)
        return None
    if parent != "core":
        for g, k, _ in cands:
            if g == parent:
                return (g, k)
    if len(cands) == 1:
        return cands[0][:2]
    core = [c for c in cands if c[0] == ""]
    return core[0][:2] if core else None


def _ns_of(rel: Path) -> str | None:
    parts = rel.parts
    if len(parts) >= 2 and parts[0] == "namespaces":
        return parts[1]
    return None


def _tail(p: Path) -> tuple[list[str], bool]:
    size = p.stat().st_size
    with open(p, "rb") as f:
        if size > LOG_TAIL_BYTES:
            f.seek(size - LOG_TAIL_BYTES)
            data = f.read()
            text = data.decode("utf-8", "replace").split("\n", 1)[-1]
            truncated = True
        else:
            text = f.read().decode("utf-8", "replace")
            truncated = False
    lines = text.splitlines()
    if len(lines) > LOG_TAIL_LINES:
        lines = lines[-LOG_TAIL_LINES:]
        truncated = True
    return lines, truncated


def _ingest_logs(root: Path, state: ClusterState, label: str) -> None:
    ns_dir = root / "namespaces"
    if not ns_dir.is_dir():
        return
    found: dict[tuple[str, str, str, str], Path] = {}
    for logs_dir in ns_dir.glob("*/pods/*/**/logs"):
        rel = logs_dir.relative_to(root).parts  # namespaces/<ns>/pods/<pod>/.../<container>/logs
        if len(rel) < 6 or rel[2] != "pods":
            continue
        ns, pod, container = rel[1], rel[3], rel[-2]
        for which in ("current", "previous"):
            for fname in (f"{which}.log", f"{which}.insecure.log"):
                f = logs_dir / fname
                if f.is_file() and not f.is_symlink() and f.stat().st_size > 0:
                    found.setdefault((ns, pod, container, which), f)
                    break
    for key, f in found.items():
        try:
            lines, truncated = _tail(f)
        except OSError as e:
            state.notes.append(f"could not read {f.name}: {e}")
            continue
        state.logs[key] = LogExcerpt(key[0], key[1], key[2], key[3], lines,
                                     f"{label}:{f.relative_to(root)}", truncated, 0 if truncated else 1)


def _timestamp_file(root: Path) -> datetime | None:
    for cand in (root / "timestamp", root.parent / "timestamp"):
        if cand.is_file():
            lines = [l for l in _read_head(cand, 4096).splitlines() if l.strip()]
            if not lines:
                continue
            m = re.match(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(\.\d+)? ([+-]\d{4})", lines[-1])
            if m:
                frac = (m.group(3) or ".0")[:7]
                return datetime.strptime(f"{m.group(1)} {m.group(2)}{frac} {m.group(4)}", "%Y-%m-%d %H:%M:%S.%f %z")
    return None


def _capture_time(base: Path, roots: list[Path], state: ClusterState) -> CaptureTime:
    for r in roots:
        ts = _timestamp_file(r)
        if ts:
            return CaptureTime(ts.astimezone(timezone.utc), "timestamp file (end of collection)", "exact")
    data_ts: list[datetime] = []
    for n in state.list(NODE):
        for c in (n.get("status") or {}).get("conditions") or []:
            t = parse_time(c.get("lastHeartbeatTime"))
            if t:
                data_ts.append(t)
    for lease in state.list(("coordination.k8s.io", "Lease")):
        t = parse_time((lease.get("spec") or {}).get("renewTime"))
        if t:
            data_ts.append(t)
    _, ev_last = state.time_range()
    if ev_last:
        data_ts.append(ev_last)
    latest = max(data_ts) if data_ts else None
    for p in [base, *roots, *base.parents][:6]:
        m = _EPOCH_DIR.search(p.name)
        if m:
            dt = datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc)
            if latest is None or abs((dt - latest).total_seconds()) < 86400:
                return CaptureTime(dt, f"directory name '{p.name}' (Unix time)", "estimated")
    if latest:
        return CaptureTime(latest, "latest node heartbeat / lease / Event time in the data", "estimated")
    return CaptureTime(None, "no timestamp available", "unknown")


def load_archive(path: str | Path, cluster: str | None = None) -> ClusterState:
    p = Path(path).expanduser()
    with open_source(p) as base:
        os.listdir(base)  # surface PermissionError instead of "no content" (e.g. SELinux-blocked mounts)
        roots = find_roots(base)
        if not roots:
            raise ArchiveError(f"{p}: no must-gather content (no namespaces/ or cluster-scoped-resources/ directory)")
        label = f"archive:{p.name}"
        state = ClusterState(cluster=cluster or p.name.removesuffix(".tar.gz").removesuffix(".tgz"),
                             mode="offline", source=label)
        state.archive_format = detect_format(roots)
        api: dict[str, list[tuple[str, str, bool]]] = {}
        for r in roots:
            api.update(parse_api_resources(r / "cluster-scoped-resources" / "api-resources.txt"))
        if api:
            state.coverage.installed = {(g, k) for v in api.values() for g, k, _ in v}
        xks = state.archive_format.startswith("rhoai-xks")
        for r in roots:
            _ingest_root(r, state, label, api, xks)
            _ingest_logs(r, state, label)
        state.platform, state.platform_evidence = detect_platform(state.list(NODE))
        state.captured_at = _capture_time(base, roots, state)
        if len(roots) > 1:
            state.notes.append(f"merged {len(roots)} collection roots: " + ", ".join(str(r.relative_to(base)) or "." for r in roots))
        return state


def _ingest_root(root: Path, state: ClusterState, label: str, api, xks: bool) -> None:
    extra: dict[str, int] = {}
    _walk_root(root, state, label, api, xks, extra)
    for top, n in sorted(extra.items()):
        state.notes.append(f"{n} object(s) came from '{top}/', which is not part of the collector layout (added by hand?)")


def _walk_root(root: Path, state: ClusterState, label: str, api, xks: bool, extra: dict[str, int]) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        if "helm" in dirnames:
            state.notes.append(f"skipped Helm release manifests under {Path(dirpath, 'helm').relative_to(root)} (desired state, not live)")
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        if os.path.basename(dirpath) == "logs":
            continue
        for fn in filenames:
            if not fn.endswith((".yaml", ".yml")) or fn in SKIP_FILES:
                continue
            f = Path(dirpath) / fn
            rel = f.relative_to(root)
            if f.is_symlink():  # never follow links out of the archive
                state.notes.append(f"skipped symlink {rel}")
                continue
            try:
                if f.stat().st_size > MAX_FILE_BYTES:
                    state.notes.append(f"skipped oversized file {rel}")
                    continue
                with open(f, "rb") as fh:
                    docs = list(yaml.load_all(fh, Loader=_Loader))
            except (OSError, yaml.YAMLError) as e:
                state.notes.append(f"unparseable {rel}: {type(e).__name__}")
                continue
            ns = _ns_of(rel)
            cluster_scoped = rel.parts[0] == "cluster-scoped-resources"
            n_items = 0
            for doc in docs:
                for item in iter_items(doc):
                    n_items += 1
                    kind = item.get("kind")
                    gk = (api_group(item.get("apiVersion")), kind)
                    if kind == "Event":
                        ev = normalise_event(item, f"{label}:{rel}")
                        if ev:
                            state.add_event(ev)
                        if ns:
                            state.coverage.mark(("", "Event"), ns, Coverage.PRESENT)
                        continue
                    if state.add(item, f"{label}:{rel}"):
                        if rel.parts[0] not in ("namespaces", "cluster-scoped-resources"):
                            extra[rel.parts[0]] = extra.get(rel.parts[0], 0) + 1
                        item_ns = meta(item).get("namespace") or ""
                        state.coverage.mark(gk, item_ns, Coverage.PRESENT)
                        if not item_ns:
                            state.coverage.cluster_wide.add(gk)
            if n_items == 0:
                gk = _gk_from_path(f, api)
                if gk and ns:
                    state.coverage.mark(gk, ns, Coverage.EMPTY)
                elif gk and cluster_scoped:
                    state.coverage.cluster_wide.add(gk)
            if xks and ns and rel.parts == ("namespaces", ns, f"{ns}.yaml") and api:
                # kubectl_inspect of a whole namespace: every installed kind was enumerated,
                # and kinds with zero objects are skipped by the collector.
                state.coverage.namespaces_full.add(ns)
