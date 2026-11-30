"""Pure helpers implementing the Kubernetes semantics the detectors depend on.

Semantics follow the core/v1 API documentation for Taint/Toleration,
NodeSelector/NodeAffinity and resource requests. No cluster access here.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

# Matches rhaii-cluster-validation pkg/controller/controller.go gpuResourceNames.
GPU_RESOURCES = ("nvidia.com/gpu", "amd.com/gpu")
GPU_PRESENT_LABELS = {"nvidia.com/gpu": "nvidia.com/gpu.present", "amd.com/gpu": "amd.com/gpu.present"}

_SUFFIX = {
    "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60,
    "n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"),
    "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "P": 10**15, "E": 10**18,
}
_QTY = re.compile(r"^([+-]?[0-9.]+(?:[eE][+-]?[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E)?$")


def parse_quantity(v: Any) -> float:
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    m = _QTY.match(str(v).strip())
    if not m:
        return 0.0
    try:
        num = Decimal(m.group(1))
    except InvalidOperation:
        return 0.0
    if m.group(2):
        num *= Decimal(_SUFFIX[m.group(2)])
    return float(num)


def parse_time(v: Any) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    # trim sub-microsecond precision (MicroTime may carry 9 digits)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def meta(obj: dict) -> dict:
    return obj.get("metadata") or {}


def condition(obj: dict, ctype: str) -> dict | None:
    for c in (obj.get("status") or {}).get("conditions") or []:
        if c.get("type") == ctype:
            return c
    return None


def _container_resources(c: dict) -> dict[str, float]:
    res = c.get("resources") or {}
    req = dict(res.get("requests") or {})
    # A limit without a request implies request == limit.
    for k, v in (res.get("limits") or {}).items():
        req.setdefault(k, v)
    return {k: parse_quantity(v) for k, v in req.items()}


def pod_requests(pod: dict) -> dict[str, float]:
    spec = pod.get("spec") or {}
    total: dict[str, float] = {}
    for c in spec.get("containers") or []:
        for k, v in _container_resources(c).items():
            total[k] = total.get(k, 0.0) + v
    for c in spec.get("initContainers") or []:
        for k, v in _container_resources(c).items():
            if c.get("restartPolicy") == "Always":  # sidecar: runs alongside
                total[k] = total.get(k, 0.0) + v
            else:
                total[k] = max(total.get(k, 0.0), v)
    for k, v in (spec.get("overhead") or {}).items():
        total[k] = total.get(k, 0.0) + parse_quantity(v)
    return total


def gpu_requests(pod: dict) -> dict[str, float]:
    return {k: v for k, v in pod_requests(pod).items() if k in GPU_RESOURCES and v > 0}


def pod_terminated(pod: dict) -> bool:
    return (pod.get("status") or {}).get("phase") in ("Succeeded", "Failed")


def tolerates(toleration: dict, taint: dict) -> bool:
    t_effect = toleration.get("effect") or ""
    if t_effect and t_effect != taint.get("effect"):
        return False
    op = toleration.get("operator") or "Equal"
    key = toleration.get("key") or ""
    if not key:
        return op == "Exists"
    if key != taint.get("key"):
        return False
    if op == "Exists":
        return True
    return (toleration.get("value") or "") == (taint.get("value") or "")


def untolerated_taints(pod: dict, node: dict) -> list[dict]:
    tols = (pod.get("spec") or {}).get("tolerations") or []
    out = []
    for taint in (node.get("spec") or {}).get("taints") or []:
        if taint.get("effect") not in ("NoSchedule", "NoExecute"):
            continue
        if not any(tolerates(t, taint) for t in tols):
            out.append(taint)
    return out


def _match_expr(expr: dict, values: dict[str, str]) -> bool:
    key, op, vals = expr.get("key"), expr.get("operator"), expr.get("values") or []
    present = key in values
    v = values.get(key)
    if op == "In":
        return present and v in vals
    if op == "NotIn":
        return not present or v not in vals
    if op == "Exists":
        return present
    if op == "DoesNotExist":
        return not present
    if op in ("Gt", "Lt") and present and vals:
        try:
            a, b = int(v), int(vals[0])
        except (TypeError, ValueError):
            return False
        return a > b if op == "Gt" else a < b
    return False


def selector_mismatches(pod: dict, node: dict) -> list[str]:
    """Human-readable reasons the node fails the pod's nodeSelector / required affinity."""
    spec = pod.get("spec") or {}
    labels = meta(node).get("labels") or {}
    reasons = []
    for k, v in (spec.get("nodeSelector") or {}).items():
        if labels.get(k) != v:
            have = labels.get(k)
            reasons.append(f"nodeSelector {k}={v} (node has {k}={have})" if have is not None else f"nodeSelector {k}={v} (label absent)")
    req = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
           .get("requiredDuringSchedulingIgnoredDuringExecution") or {})
    terms = req.get("nodeSelectorTerms")
    if terms is not None:
        fields = {"metadata.name": meta(node).get("name", "")}
        ok = False
        for term in terms:
            exprs = term.get("matchExpressions") or []
            fexprs = term.get("matchFields") or []
            if not exprs and not fexprs:
                continue  # empty term matches nothing
            if all(_match_expr(e, labels) for e in exprs) and all(_match_expr(e, fields) for e in fexprs):
                ok = True
                break
        if not ok:
            reasons.append("required nodeAffinity terms not satisfied")
    return reasons


def node_ready(node: dict) -> bool:
    c = condition(node, "Ready")
    return bool(c and c.get("status") == "True")


def node_allocatable(node: dict, resource: str) -> float:
    return parse_quantity(((node.get("status") or {}).get("allocatable") or {}).get(resource))


def label_selector_matches(selector: dict | None, labels: dict) -> bool:
    """metav1.LabelSelector (matchLabels + matchExpressions). Empty selector matches all."""
    if not selector:
        return True
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    return all(_match_expr(e, labels) for e in selector.get("matchExpressions") or [])


def controller_owner(obj: dict) -> dict | None:
    owners = meta(obj).get("ownerReferences") or []
    for o in owners:
        if o.get("controller"):
            return o
    return owners[0] if owners else None


def api_group(api_version: str | None) -> str:
    if not api_version or "/" not in api_version:
        return ""
    return api_version.split("/", 1)[0]
