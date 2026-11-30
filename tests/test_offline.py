"""Archive parsing, capture time, coverage, timeline."""

from __future__ import annotations

import filecmp
import io
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from llmd_pulse.offline.loader import ArchiveError, find_roots, load_archive
from llmd_pulse.offline.timeline import build_timeline
from llmd_pulse.state import POOL_V1, Coverage

from conftest import FIXTURES, ROOT, SAMPLES, fixture_path


def test_xks_layout_and_capture_time_from_directory_name():
    s = load_archive(fixture_path("gpu-missing-toleration"))
    assert s.archive_format.startswith("rhoai-xks-must-gather")
    assert s.captured_at.confidence == "estimated" and "Unix time" in s.captured_at.source
    assert s.captured_at.value.isoformat() == "2026-11-20T10:00:00+00:00"


def test_events_from_both_collector_files_are_deduplicated():
    s = load_archive(fixture_path("gpu-missing-toleration"))
    assert len([e for e in s.events.values() if e.reason == "FailedScheduling"]) == 1


def test_objects_indexed_by_content_not_path():
    # HTTPRoute appears in core/httproutes.yaml (collector quirk) and in its run_k8sgather dir.
    s = load_archive(next((SAMPLES / "demo-cluster").iterdir()))
    routes = s.list(("gateway.networking.k8s.io", "HTTPRoute"))
    assert sorted(r["metadata"]["name"] for r in routes) == ["gemma-route", "qwen-route"]


def test_coverage_distinguishes_empty_from_not_collected():
    s = load_archive(fixture_path("gpu-missing-toleration"))
    assert s.coverage.status(POOL_V1, "llm") == Coverage.EMPTY  # file present with zero items
    assert s.coverage.status(POOL_V1, "elsewhere") == Coverage.UNKNOWN
    assert s.coverage.status(("example.com", "Widget"), "llm") == Coverage.NOT_INSTALLED  # not in api-resources


def test_tarball_is_extracted_safely(tmp_path):
    src = fixture_path("gpu-insufficient-capacity")
    tgz = tmp_path / "mg.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(src, arcname=".")
    s = load_archive(tgz)
    assert s.objects and s.platform == "EKS"


def test_tarball_with_path_traversal_is_rejected(tmp_path):
    tgz = tmp_path / "evil.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        data = b"pwned"
        info = tarfile.TarInfo("../../escape.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(Exception):
        load_archive(tgz)
    assert not (tmp_path.parent / "escape.txt").exists()


def test_symlinks_inside_archive_dirs_are_not_followed(tmp_path):
    root = tmp_path / "mg"
    shutil.copytree(fixture_path("gpu-missing-toleration"), root)
    outside = tmp_path / "outside.yaml"
    outside.write_text("apiVersion: v1\nkind: Service\nmetadata: {name: leaked, namespace: llm}\n")
    (root / "namespaces" / "llm" / "core" / "leak.yaml").symlink_to(outside)
    s = load_archive(root)
    assert s.get(("", "Service"), "llm", "leaked") is None
    assert any("symlink" in n for n in s.notes)


def test_helm_release_manifests_are_not_ingested(tmp_path):
    # Newer collectors write `helm get manifest` output to namespaces/<ns>/helm/<release>/manifest.yaml.
    root = tmp_path / "mg"
    shutil.copytree(fixture_path("gpu-missing-toleration"), root)
    rel = root / "namespaces" / "llm" / "helm" / "rhaii"
    rel.mkdir(parents=True)
    (rel / "manifest.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: phantom, namespace: llm}\n---\n"
        "apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: llm}\nstringData: {token: x}\n")
    s = load_archive(root)
    assert s.get(("apps", "Deployment"), "llm", "phantom") is None
    assert any("Helm" in n for n in s.notes)


def test_non_archive_is_reported(tmp_path):
    (tmp_path / "random").mkdir()
    with pytest.raises(ArchiveError):
        load_archive(tmp_path / "random")


def test_openshift_roots_are_found_under_image_dir():
    roots = find_roots(fixture_path("ocp-selector-mismatch"))
    assert len(roots) == 1 and roots[0].name.startswith("registry-redhat-io")
    s = load_archive(fixture_path("ocp-selector-mismatch"))
    assert ("llm", "qwen-kserve-7d9f8b6c5-x2x9z", "main", "current") not in s.logs  # empty logs are not invented


def test_timeline_orders_snapshots_and_reports_gaps():
    paths = sorted(str(p) for p in (SAMPLES / "replay").iterdir())
    tl = build_timeline(list(reversed(paths)))
    caps = [s.captured for s in tl.snapshots]
    assert caps == sorted(caps)
    assert [round(g.seconds) for g in tl.gaps] == [600, 7200]
    key = next(i.key for i in tl.snapshots[0].incidents if i.detector == "gpu-scheduling")
    assert tl.history(key, "llm") == ["active", "active", "recovered"]
    crash = next(i.key for i in tl.snapshots[0].incidents if i.detector == "crash")
    assert tl.history(crash, "llm")[-1] == "absent"


def test_timeline_skips_duplicate_archives(tmp_path):
    p = next((SAMPLES / "demo-cluster").iterdir())
    copy = tmp_path / p.name
    shutil.copytree(p, copy)
    tl = build_timeline([str(p), str(copy)])
    assert len(tl.snapshots) == 1
    assert any("duplicates" in n for n in tl.notes)


def test_timeline_refuses_to_merge_different_clusters(tmp_path):
    a = fixture_path("gpu-missing-toleration")
    other = tmp_path / "must-gather.local.1795172400"  # different capture time
    shutil.copytree(a, other)
    ns_file = other / "namespaces" / "llm" / "llm.yaml"
    ns_file.write_text(ns_file.read_text().replace("uid: ", "uid: other-cluster-"))
    tl = build_timeline([str(a), str(other)])
    assert any("different clusters" in n for n in tl.notes)
    assert len(tl.snapshots) == 1, "snapshots from different clusters must not be merged into one timeline"


def test_example_config_loads():
    from llmd_pulse.config import Config
    cfg = Config.load(str(ROOT / "examples" / "config.yaml"))
    assert cfg.namespaces == ["llm", "redhat-ods-applications"] and cfg.stale_after_seconds == 120


def test_committed_fixtures_match_generator(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_fixtures.py"), "--out", str(tmp_path)], check=True)

    def same(a: Path, b: Path) -> bool:
        cmp = filecmp.dircmp(a, b)
        if cmp.left_only or cmp.right_only or cmp.diff_files or cmp.funny_files:
            return False
        return all(same(a / d, b / d) for d in cmp.common_dirs)

    assert same(FIXTURES, tmp_path / "fixtures"), "tests/fixtures is stale: run python scripts/make_fixtures.py"
    assert same(SAMPLES, tmp_path / "samples"), "samples/ is stale: run python scripts/make_fixtures.py"
