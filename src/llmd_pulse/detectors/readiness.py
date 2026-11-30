"""Readiness failures: Running pods that are not Ready, and probe failures."""

from __future__ import annotations

import re

from ..agent import Candidate, EvidenceBook, Finding, ReadOnlyTools, conclude
from ..k8s import condition, meta
from ..model import Hypothesis, Severity, Status, Verdict
from ..state import POD
from .common import capture_or_now, created, fetch_pods, group_by_workload, pod_ref, span, workload_severity

PROBE = re.compile(r"^(Readiness|Startup|Liveness) probe (failed|errored)", re.I)
REFUSED = re.compile(r"connection refused", re.I)
TIMEOUT = re.compile(r"timeout|deadline exceeded|Client.Timeout", re.I)
HTTP_STATUS = re.compile(r"statuscode: (\d{3})", re.I)
OTHER_DETECTORS = {"CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ContainerCreating",
                   "CreateContainerConfigError", "CreateContainerError"}


def _not_ready(pod: dict) -> bool:
    st = pod.get("status") or {}
    if st.get("phase") != "Running":
        return False
    c = condition(pod, "Ready")
    if not c or c.get("status") == "True":
        return False
    # crashlooping / image-pull / still-creating containers belong to other detectors
    return not any(((cs.get("state") or {}).get("waiting") or {}).get("reason") in OTHER_DETECTORS
                   for cs in st.get("containerStatuses") or [])


def _probe_budget(pod: dict, cname: str, kind: str) -> float | None:
    for c in (pod.get("spec") or {}).get("containers") or []:
        if c.get("name") == cname:
            p = c.get(kind) or {}
            if not p:
                return None
            return (p.get("initialDelaySeconds") or 0) + (p.get("periodSeconds") or 10) * (p.get("failureThreshold") or 3)
    return None


class ReadinessDetector:
    name = "readiness"

    def candidates(self, tools: ReadOnlyTools) -> list[Candidate]:
        pods = tools.call("list_objects", group="", kind="Pod")
        unhealthy = tools.call("find_events", reason="Unhealthy")
        probed = {(e.involved.namespace, e.involved.name) for e in unhealthy if PROBE.search(e.message)}
        chosen = [p for p in pods if _not_ready(p)
                  or ((meta(p).get("namespace"), meta(p).get("name")) in probed and (p.get("status") or {}).get("phase") == "Running")]
        return group_by_workload(tools, chosen)

    def investigate(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding | None:
        present = [p for _, p in fetch_pods(tools, cand.subjects) if p is not None]
        if not present:
            return None
        notready = [p for p in present if _not_ready(p)]
        rep = notready[0] if notready else present[0]
        r = pod_ref(rep)
        rc = condition(rep, "Ready") or {}
        e_ready = book.obj(POD, rep, "status.conditions[Ready]", f"Ready={rc.get('status', '?')} reason={rc.get('reason') or '-'}")
        events = tools.call("list_events", kind="Pod", namespace=r.namespace, name=r.name)
        probes = [e for e in events if e.reason == "Unhealthy" and PROBE.search(e.message)]
        ev_ids = [book.event(e) for e in probes[-3:]]
        text = " ".join(e.message for e in probes)
        kinds = sorted({PROBE.search(e.message).group(1).lower() for e in probes})
        hyps: list[Hypothesis] = []
        missing: list[str] = []
        cname = next((c.get("name") for c in (rep.get("spec") or {}).get("containers") or []), "")
        start_budget = _probe_budget(rep, cname, "startupProbe")
        if probes:
            budget_txt = f" Startup probe allows ≈{start_budget:.0f}s." if start_budget else ""
            if REFUSED.search(text):
                hyps.append(Hypothesis("ready.endpoint_not_listening", "server not listening on probe port (yet)",
                                       Verdict.SUPPORTED if notready else Verdict.POSSIBLE,
                                       "Probes report connection refused: the server process is not accepting connections. "
                                       "For vLLM this is normal while the model loads; persistent failures mean startup is "
                                       "slow or failing." + budget_txt, ev_ids + [e_ready],
                                       next_check=f"Check the container log for model-loading progress: `kubectl logs -n {r.namespace} {r.name} -c {cname}`."))
            if TIMEOUT.search(text):
                hyps.append(Hypothesis("ready.probe_timeout", "probe timing out", Verdict.SUPPORTED if notready else Verdict.POSSIBLE,
                                       "Probes time out: the server is overloaded or the probe timeout is too short.",
                                       ev_ids + [e_ready], next_check="Compare probe timeoutSeconds with server latency under load."))
            codes = sorted(set(HTTP_STATUS.findall(text)))
            if codes:
                hyps.append(Hypothesis("ready.http_error", "health endpoint returns HTTP " + "/".join(codes),
                                       Verdict.SUPPORTED if notready else Verdict.POSSIBLE,
                                       "The server answers the probe with an error status.", ev_ids + [e_ready],
                                       next_check="Check the server's health endpoint and recent log errors."))
            if not hyps:
                hyps.append(Hypothesis("ready.probe_failing", f"{'/'.join(kinds)} probe failing", Verdict.POSSIBLE,
                                       "Probe failures recorded; the error does not match a known signature.", ev_ids + [e_ready],
                                       next_check="Read the probe failure messages in the Events pane."))
        else:
            missing.append("No probe failure Events (they may have expired or not been collected).")
            hyps.append(Hypothesis("ready.unknown", "not Ready (no probe evidence)", Verdict.POSSIBLE,
                                   "The pod reports Ready=False without probe failure Events.", [e_ready],
                                   next_check=f"`kubectl describe pod -n {r.namespace} {r.name}`."))
        for h in hyps:
            tools.trace.decide("hypothesis", h.verdict.value, h.cause, h.supporting)
        first, last = span(probes, created(rep))
        if notready:
            d = conclude(f"{cand.workload} has pods that are not Ready", hyps, missing)
            return Finding(cand.workload, cand.subjects, workload_severity(tools, cand.workload, present), Status.ACTIVE,
                           f"{len(notready)} pod(s) Running but not Ready", d, first, last or capture_or_now(tools),
                           "Ready=False")
        d = conclude(f"{cand.workload} had probe failures", hyps, missing)
        d.summary = f"{cand.workload} had {'/'.join(kinds)} probe failures earlier; its pods are Ready in the current data."
        return Finding(cand.workload, cand.subjects, Severity.INFO, Status.RECOVERED,
                       "probe failures (recovered)", d, first, last, "pods Ready now")
