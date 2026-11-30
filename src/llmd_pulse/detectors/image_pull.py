"""Image pull failures (ErrImagePull / ImagePullBackOff / InvalidImageName)."""

from __future__ import annotations

import re

from ..agent import Candidate, EvidenceBook, Finding, ReadOnlyTools, conclude
from ..k8s import meta
from ..model import Hypothesis, Status, Verdict
from ..state import POD
from .common import capture_or_now, created, fetch_pods, group_by_workload, pod_ref, span, workload_severity

WAITING = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}

# (cause, title, pattern, next check). Patterns are matched against untrusted
# Event text only to classify; the text itself is never echoed into conclusions.
PATTERNS = [
    ("image.not_found", "image or tag not found",
     re.compile(r"not found|manifest unknown|name unknown|404", re.I),
     "Verify the image reference and tag exist in the registry."),
    ("image.unauthorized", "registry authentication failed",
     re.compile(r"unauthorized|authentication required|403|denied|forbidden|no basic auth credentials", re.I),
     "Check imagePullSecrets on the pod/ServiceAccount and registry credentials."),
    ("image.network", "registry unreachable",
     re.compile(r"i/o timeout|dial tcp|no such host|tls handshake|connection refused|context deadline exceeded", re.I),
     "Check node egress, proxy and DNS for the registry host."),
    ("image.rate_limited", "registry rate limit",
     re.compile(r"toomanyrequests|rate limit|429", re.I),
     "Use authenticated pulls or a mirror registry."),
    ("image.invalid_reference", "invalid image reference",
     re.compile(r"InvalidImageName|invalid reference format", re.I),
     "Fix the image reference syntax in the workload template."),
]


def _failing_containers(pod: dict) -> list[tuple[str, str, str]]:
    out = []
    st = pod.get("status") or {}
    for cs in (st.get("containerStatuses") or []) + (st.get("initContainerStatuses") or []):
        w = (cs.get("state") or {}).get("waiting") or {}
        if w.get("reason") in WAITING:
            out.append((cs.get("name") or "", w.get("reason") or "", cs.get("image") or ""))
    return out


class ImagePullDetector:
    name = "image-pull"

    def candidates(self, tools: ReadOnlyTools) -> list[Candidate]:
        pods = tools.call("list_objects", group="", kind="Pod")
        return group_by_workload(tools, [p for p in pods if _failing_containers(p)])

    def investigate(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding | None:
        present = [p for _, p in fetch_pods(tools, cand.subjects) if p is not None]
        failing = [p for p in present if _failing_containers(p)]
        if not failing:
            return None
        rep = failing[0]
        r = pod_ref(rep)
        ids = []
        for cname, reason, image in _failing_containers(rep):
            ids.append(book.obj(POD, rep, f"status.containerStatuses[{cname}].state.waiting",
                                f"Container {cname} waiting: {reason} (image {image})"))
        events = tools.call("list_events", kind="Pod", namespace=r.namespace, name=r.name)
        pull = [e for e in events if e.reason in ("Failed", "BackOff", "InspectFailed", "ErrImageNeverPull")
                and ("image" in e.message.lower() or e.reason == "InspectFailed")]
        ev_ids = [book.event(e) for e in pull[-3:]]
        secrets = [s.get("name") for s in (rep.get("spec") or {}).get("imagePullSecrets") or []]
        e_sec = book.obj(POD, rep, "spec.imagePullSecrets",
                         f"imagePullSecrets: {', '.join(secrets) if secrets else 'none on pod'} (secret contents are never read)")
        text = " ".join(e.message for e in pull)
        hyps = []
        for cause, title, pat, nxt in PATTERNS:
            if pat.search(text):
                sup = ev_ids + ids + ([e_sec] if cause == "image.unauthorized" else [])
                hyps.append(Hypothesis(cause, title, Verdict.SUPPORTED,
                                       f"The kubelet's pull error Event matches the '{title}' signature.", sup, next_check=nxt))
        missing = []
        if not pull:
            missing.append("No image pull Event for the pod; only the container waiting reason is available.")
            hyps.append(Hypothesis("image.unknown", "image pull failing (reason not recorded)", Verdict.POSSIBLE,
                                   "Containers are waiting on an image pull, but no Event explains why.", ids,
                                   next_check=f"`kubectl describe pod -n {r.namespace} {r.name}` to see the pull error."))
        elif not hyps:
            hyps.append(Hypothesis("image.unknown", "image pull failing (unrecognised error)", Verdict.POSSIBLE,
                                   "The pull error Event does not match a known signature; read it in the Events pane.",
                                   ev_ids + ids, next_check="Read the full pull error in the Events pane."))
        for h in hyps:
            tools.trace.decide("hypothesis", h.verdict.value, h.cause, h.supporting)
        first, last = span(pull, created(rep))
        d = conclude(f"{cand.workload} cannot pull its image", hyps, missing)
        return Finding(cand.workload, cand.subjects, workload_severity(tools, cand.workload, present), Status.ACTIVE,
                       f"{len(failing)} pod(s) failing image pull", d, first, last or capture_or_now(tools),
                       "container waiting on image pull")
