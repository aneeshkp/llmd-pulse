"""Platform detection.

Ported from opendatahub-io/rhaii-cluster-validation pkg/config/detect.go
(DetectPlatform): OCP label first (OpenShift can run on AWS/Azure), then
CoreWeave labels, then AKS/EKS provider IDs or labels.
"""

from __future__ import annotations

from .k8s import meta


def detect_platform(nodes: list[dict]) -> tuple[str, str]:
    """Returns (platform, evidence)."""
    if not nodes:
        return "unknown", "no Node objects available"
    for n in nodes:
        labels = meta(n).get("labels") or {}
        name = meta(n).get("name")
        if "node.openshift.io/os_id" in labels:
            return "OCP", f"node {name} has label node.openshift.io/os_id"
        for k in labels:
            if "coreweave" in k:
                return "CoreWeave", f"node {name} has label {k}"
    for n in nodes:
        pid = (n.get("spec") or {}).get("providerID") or ""
        labels = meta(n).get("labels") or {}
        name = meta(n).get("name")
        if pid.startswith("azure://") or "kubernetes.azure.com/cluster" in labels:
            return "AKS", f"node {name} providerID/label indicates Azure"
        if pid.startswith("aws://") or "eks.amazonaws.com/nodegroup" in labels:
            return "EKS", f"node {name} providerID/label indicates AWS EKS"
    return "unknown", "no platform-specific node labels or provider IDs"
