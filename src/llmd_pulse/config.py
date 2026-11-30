"""Configuration file (YAML). Every key is optional."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml


@dataclass
class Config:
    cluster_name: str | None = None
    context: str | None = None
    kubeconfig: str | None = None
    namespaces: list[str] = field(default_factory=list)  # empty = all namespaces
    reconcile_interval_seconds: float = 60
    watch_timeout_seconds: int = 300
    stale_after_seconds: float = 120
    log_tail_lines: int = 200
    log_limit_bytes: int = 64 * 1024
    trace_dir: str | None = None

    @classmethod
    def load(cls, path: str | None) -> "Config":
        if not path:
            return cls()
        raw = yaml.safe_load(Path(path).read_text()) or {}
        known = {f.name for f in fields(cls)}
        unknown = set(raw) - known
        if unknown:
            raise SystemExit(f"{path}: unknown config keys: {', '.join(sorted(unknown))}")
        return cls(**raw)
