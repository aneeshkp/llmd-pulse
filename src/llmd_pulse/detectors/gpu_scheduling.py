"""GPU scheduling investigation.

Correlates the Pending pod, its owner workload, FailedScheduling Events, GPU
requests, node allocatable, GPU usage per node, taints/tolerations,
nodeSelector/affinity and node readiness, and distinguishes:

  gpu.resource_not_advertised  no node advertises the requested GPU resource
  gpu.missing_toleration       GPU nodes carry a taint the pod does not tolerate
  gpu.selector_mismatch        GPU nodes fail the pod's nodeSelector/affinity
  gpu.insufficient_capacity    eligible GPU nodes have too few free GPUs
  gpu.insufficient_cpu_memory  eligible GPU nodes lack CPU/memory for the pod
  gpu.nodes_not_ready          eligible GPU nodes are NotReady/cordoned
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..agent import Candidate, EvidenceBook, Finding, ReadOnlyTools, conclude
from ..k8s import (
    GPU_PRESENT_LABELS, condition, gpu_requests, meta, node_allocatable, node_ready, pod_requests,
    pod_terminated, selector_mismatches, untolerated_taints,
)
from ..model import Hypothesis, ObjRef, Severity, Status, Verdict
from ..state import NODE, POD, Coverage, NormEvent
from .common import capture_or_now, created, fetch_pods, group_by_workload, pod_ref, span, workload_severity

READINESS_TAINT_PREFIX = "node.kubernetes.io/"
_ITEM = re.compile(r"^\s*(\d+)\s+(.*?)\s*$")
# Tokens lifted out of Event text are restricted to Kubernetes name characters,
# so an untrusted message cannot smuggle prose into the agent's conclusions.
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./_-]{0,252}$")


def _token(s: str) -> str | None:
    s = s.strip()
    return s if _TOKEN.match(s) else None


@dataclass
class SchedMessage:
    total: int | None = None
    insufficient: dict[str, int] = field(default_factory=dict)
    taints: dict[str, int] = field(default_factory=dict)
    selector: int = 0
    unschedulable: int = 0
    other: list[str] = field(default_factory=list)


def parse_failed_scheduling(msg: str) -> SchedMessage:
    """Parse '0/4 nodes are available: 1 Insufficient cpu, 4 Insufficient nvidia.com/gpu. preemption: ...'."""
    out = SchedMessage()
    m = re.search(r"(\d+)/(\d+) nodes are available:\s*(.*)", msg)
    if not m:
        return out
    out.total = int(m.group(2))
    body = re.split(r"\.\s*preemption:", m.group(3), maxsplit=1)[0].rstrip(". ")
    for part in re.split(r",\s+(?=\d+\s)", body):
        im = _ITEM.match(part)
        if not im:
            continue
        n, text = int(im.group(1)), im.group(2)
        if text.startswith("Insufficient "):
            tok = _token(text.removeprefix("Insufficient "))
            if tok:
                out.insufficient[tok] = n
        elif "untolerated taint" in text:
            tm = re.search(r"\{([^:}]+)", text)
            out.taints[(_token(tm.group(1)) if tm else None) or "(unparsed)"] = n
        elif "didn't match Pod's node affinity/selector" in text:
            out.selector += n
        elif "were unschedulable" in text:
            out.unschedulable += n
        else:
            out.other.append(text[:80])
    return out


def _unscheduled(pod: dict) -> bool:
    if (pod.get("spec") or {}).get("nodeName"):
        return False
    if pod_terminated(pod):
        return False
    c = condition(pod, "PodScheduled")
    return c is None or c.get("status") != "True"


@dataclass
class NodeView:
    name: str
    obj: dict
    advertised: float
    ready: bool
    cordoned: bool
    taints: list[dict]  # untolerated, non-readiness
    readiness_taints: list[dict]
    selector: list[str]
    used: float
    free: float
    cpu_mem_short: list[str]
    ev: str = ""

    want: float = 0.0

    @property
    def blockers(self) -> set[str]:
        """Every reason this node cannot take the pod (empty = it fits)."""
        if self.advertised <= 0:
            return {"no_gpu"}
        b = set()
        if not self.ready or self.cordoned or self.readiness_taints:
            b.add("not_ready")
        if self.taints:
            b.add("taint")
        if self.selector:
            b.add("selector")
        if self.free < self.want:
            b.add("capacity")
        if self.cpu_mem_short:
            b.add("cpu_mem")
        return b

    def fits(self, want: float) -> bool:
        return not self.blockers


class GpuSchedulingDetector:
    name = "gpu-scheduling"

    def candidates(self, tools: ReadOnlyTools) -> list[Candidate]:
        pods = tools.call("list_objects", group="", kind="Pod")
        fs_events = tools.call("find_events", reason="FailedScheduling")
        fs_pods = {(e.involved.namespace, e.involved.name) for e in fs_events if e.involved.kind == "Pod"}
        chosen = []
        seen = set()
        for p in pods:
            md = meta(p)
            k = (md.get("namespace"), md.get("name"))
            if not gpu_requests(p):
                continue
            if _unscheduled(p) or k in fs_pods:
                chosen.append(p)
                seen.add(k)
        cands = group_by_workload(tools, chosen)
        # FailedScheduling about GPUs for pods that no longer exist.
        gone: dict[tuple[str, str], NormEvent] = {}
        for e in fs_events:
            k = (e.involved.namespace, e.involved.name)
            if k in seen or e.involved.kind != "Pod":
                continue
            if any(p for p in pods if (meta(p).get("namespace"), meta(p).get("name")) == k):
                continue
            if any(r in e.message for r in ("nvidia.com/gpu", "amd.com/gpu")):
                gone[k] = e
        for (ns, name) in gone:
            cands.append(Candidate(ObjRef("Pod", ns, name), [ObjRef("Pod", ns, name)], hint="gone"))
        return cands

    def investigate(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding | None:
        trace = tools.trace
        fetched = fetch_pods(tools, cand.subjects)
        present = [p for _, p in fetched if p is not None]
        pending = [p for p in present if _unscheduled(p)]
        wl = cand.workload

        if not present:
            return self._gone(cand, tools, book)

        rep = pending[0] if pending else present[0]
        rep_ref = pod_ref(rep)
        events = tools.call("list_events", kind="Pod", namespace=rep_ref.namespace, name=rep_ref.name)
        fs = [e for e in events if e.reason == "FailedScheduling"]
        fs_ids = [book.event(e) for e in fs[-3:]]
        parsed = parse_failed_scheduling(fs[-1].message) if fs else SchedMessage()
        first, last = span(fs, created(rep))

        req = gpu_requests(rep)
        res, want = next(iter(req.items()))
        e_req = book.obj(POD, rep, f"spec.containers[*].resources[{res}]", f"Pod {rep_ref.name} requests {res}={want:g}")
        trace.decide("gpu-request", f"{res}={want:g}", "Effective pod request (limits imply requests; init containers use max).", [e_req])

        if not pending:
            return self._recovered(cand, rep, res, want, fs, parsed, e_req, fs_ids, first, last, tools, book)

        cond = condition(rep, "PodScheduled")
        e_cond = None
        if cond:
            e_cond = book.obj(POD, rep, "status.conditions[PodScheduled]",
                              f"PodScheduled={cond.get('status')} reason={cond.get('reason') or '-'}")
        missing: list[str] = []
        uncertainty: list[str] = []
        if not fs:
            missing.append("No FailedScheduling Event for the pod (Events may have expired or not been collected).")

        nodes = tools.call("list_nodes")
        node_cov = tools.call("coverage", group="", kind="Node", namespace="")
        all_pods = tools.call("list_objects", group="", kind="Pod")
        pod_cov = tools.call("coverage", group="", kind="Pod", namespace="")
        usage_complete = pod_cov in (Coverage.PRESENT, Coverage.EMPTY)
        if not usage_complete:
            uncertainty.append("GPU/CPU usage per node only counts pods in the collected namespaces; pods elsewhere may consume more.")

        base = [e_req] + ([e_cond] if e_cond else [])
        if not nodes:
            e_m = book.missing(f"No Node objects in this source (coverage: {node_cov}).", NODE, "")
            missing.append("Node objects are unavailable, so GPU advertisement, taints, selectors and capacity cannot be checked.")
            hyps = self._from_message_only(res, parsed, fs_ids, e_m)
            trace.decide("node-analysis", "skipped", "No Node objects available; falling back to the scheduler message.", [e_m])
            diag = conclude(f"{wl} is unschedulable", hyps, missing, uncertainty)
            trace.decide("conclusion", diag.primary_cause or "undetermined", diag.summary, [h for x in hyps for h in x.supporting])
            return Finding(wl, cand.subjects, workload_severity(tools, wl, present), Status.ACTIVE,
                           f"{len(pending)} pod(s) Pending: GPU scheduling", diag, first, last or capture_or_now(tools),
                           "pod is unscheduled")

        views = self._node_views(rep, res, want, nodes, all_pods, book, tools)
        gpu_nodes = [v for v in views if v.advertised > 0]
        for v in views:
            trace.decide("node", ",".join(sorted(v.blockers)) or "fits",
                         f"{v.name}: advertised {res}={v.advertised:g}, free≈{v.free:g}", [v.ev])

        hyps: list[Hypothesis] = []
        all_ev = [v.ev for v in views]
        gpu_ev = [v.ev for v in gpu_nodes]
        labelled = [v for v in views if v.advertised <= 0
                    and (meta(v.obj).get("labels") or {}).get(GPU_PRESENT_LABELS.get(res, ""), "") == "true"]

        # 1. advertisement
        if not gpu_nodes:
            expl = f"None of the {len(views)} node(s) advertises allocatable {res}."
            if labelled:
                expl += (f" Node(s) {', '.join(v.name for v in labelled)} are labelled {GPU_PRESENT_LABELS[res]}=true "
                         f"but advertise no {res}: the device plugin has not registered the resource.")
            if parsed.insufficient.get(res):
                expl += f" The scheduler reports 'Insufficient {res}', which looks identical to a full cluster without node data."
            hyps.append(Hypothesis("gpu.resource_not_advertised", f"no node advertises {res}", Verdict.SUPPORTED, expl,
                                   all_ev + fs_ids + [e_req],
                                   next_check=f"Check the GPU device plugin / GPU operator on the GPU nodes and `kubectl describe node <node>` (Allocatable: {res})."))
        else:
            hyps.append(Hypothesis("gpu.resource_not_advertised", f"no node advertises {res}", Verdict.RULED_OUT,
                                   f"{len(gpu_nodes)} node(s) advertise {res}.", contradicting=gpu_ev))

        if gpu_nodes:
            hyps += self._gpu_node_hypotheses(res, want, gpu_nodes, parsed, fs_ids, e_req, usage_complete, uncertainty)

        # Event vs current state cross-checks.
        current_taints = {t.get("key") for v in views for t in v.taints + v.readiness_taints}
        for key in parsed.taints:
            if key not in current_taints:
                uncertainty.append(f"The last FailedScheduling Event reported an untolerated taint '{key}' that no node carries "
                                   "in the current node data; nodes may have changed since the Event.")
        if parsed.total is not None and parsed.total != len(views):
            uncertainty.append(f"The scheduler saw {parsed.total} node(s) but {len(views)} Node object(s) are available.")

        diag = conclude(f"{wl} is unschedulable", hyps, missing, uncertainty)
        for h in hyps:
            trace.decide("hypothesis", h.verdict.value, f"{h.cause}: {h.title}", h.supporting)
        trace.decide("conclusion", diag.primary_cause or "not singled out", diag.summary)
        return Finding(wl, cand.subjects, workload_severity(tools, wl, present), Status.ACTIVE,
                       f"{len(pending)} pod(s) Pending: GPU scheduling", diag, first, last or capture_or_now(tools),
                       "pod is unscheduled")

    # ------------------------------------------------------------------
    def _node_views(self, pod, res, want, nodes, all_pods, book: EvidenceBook, tools) -> list[NodeView]:
        req_all = pod_requests(pod)
        pod_name = meta(pod).get("name")
        views = []
        for n in nodes:
            name = meta(n).get("name") or ""
            on_node = [p for p in all_pods if (p.get("spec") or {}).get("nodeName") == name
                       and not pod_terminated(p) and meta(p).get("name") != pod_name]
            used = sum(gpu_requests(p).get(res, 0.0) for p in on_node)
            adv = node_allocatable(n, res)
            unt = untolerated_taints(pod, n)
            short = []
            for r in ("cpu", "memory"):
                need = req_all.get(r, 0.0)
                if need <= 0:
                    continue
                alloc = node_allocatable(n, r)
                use = sum(pod_requests(p).get(r, 0.0) for p in on_node)
                if alloc and alloc - use < need:
                    short.append(r)
            v = NodeView(name, n, adv, node_ready(n), bool((n.get("spec") or {}).get("unschedulable")),
                         [t for t in unt if not str(t.get("key", "")).startswith(READINESS_TAINT_PREFIX)],
                         [t for t in unt if str(t.get("key", "")).startswith(READINESS_TAINT_PREFIX)],
                         selector_mismatches(pod, n), used, adv - used, short, want=want)
            taints = ", ".join(f"{t.get('key')}={t.get('value', '')}:{t.get('effect')}" for t in v.taints + v.readiness_taints) or "none"
            summ = (f"Node {name}: Ready={'True' if v.ready else 'False'}{' cordoned' if v.cordoned else ''}, "
                    f"allocatable {res}={adv:g}, requested by other pods≈{used:g}, untolerated taints: {taints}, "
                    f"selector: {'; '.join(v.selector) or 'matches'}"
                    + (f", short of {'/'.join(short)}" if short else ""))
            v.ev = book.obj(NODE, n, "status.allocatable, spec.taints, metadata.labels, status.conditions[Ready]", summ)
            views.append(v)
        return views

    def _gpu_node_hypotheses(self, res, want, gpu_nodes: list[NodeView], parsed: SchedMessage, fs_ids, e_req,
                             usage_complete: bool, uncertainty: list[str]) -> list[Hypothesis]:
        """A blocker is SUPPORTED when it alone blocks some GPU node or it blocks every GPU node.
        A blocker that only co-occurs with others is reported as secondary (POSSIBLE): fixing it alone would not help."""
        hyps = []
        n = len(gpu_nodes)

        def describe(code: str, nodes: list[NodeView]) -> tuple[str, str, str, str, list[str]]:
            names = ", ".join(v.name for v in nodes)
            if code == "taint":
                keys = sorted({t.get("key") for v in nodes for t in v.taints})
                return ("gpu.missing_toleration", f"missing toleration for taint {', '.join(keys)}",
                        f"GPU node(s) {names} carry taint(s) {', '.join(keys)} that the pod does not tolerate.",
                        f"Compare pod spec.tolerations with the GPU node taints ({', '.join(keys)}); add a matching toleration to the workload template.",
                        fs_ids if parsed.taints else [])
            if code == "selector":
                why = sorted({r for v in nodes for r in v.selector})
                return ("gpu.selector_mismatch", "nodeSelector/affinity excludes GPU nodes",
                        f"GPU node(s) {names} fail the pod's node selection: {'; '.join(why)}.",
                        "Compare the workload's nodeSelector/nodeAffinity with the GPU node labels (`kubectl get nodes --show-labels`).",
                        fs_ids if parsed.selector else [])
            if code == "not_ready":
                return ("gpu.nodes_not_ready", "GPU node(s) NotReady or cordoned",
                        f"GPU node(s) {names} are NotReady, cordoned or carry a node.kubernetes.io/* taint.",
                        "Check node conditions and kubelet/GPU driver health: `kubectl describe node <node>`.", [])
            if code == "capacity":
                return ("gpu.insufficient_capacity", f"insufficient free {res}",
                        f"GPU node(s) have fewer than {want:g} free {res}: "
                        + ", ".join(f"{v.name} {v.free:g} free of {v.advertised:g}" for v in nodes) + ".",
                        "List GPU consumers per node (`kubectl describe node <node>` → Allocated resources) or add GPU capacity.",
                        fs_ids if parsed.insufficient.get(res) else [])
            return ("gpu.insufficient_cpu_memory", "GPU node(s) short of CPU/memory",
                    "GPU node(s) " + ", ".join(f"{v.name} (short of {'/'.join(v.cpu_mem_short)})" for v in nodes)
                    + " lack CPU/memory for the pod's requests.",
                    "Compare the pod's cpu/memory requests with the node's allocatable minus requested.", [])

        for code in ("taint", "selector", "not_ready", "capacity", "cpu_mem"):
            hit = [v for v in gpu_nodes if code in v.blockers]
            cause, title, expl, nxt, extra = describe(code, hit)
            if not hit:
                if code in ("taint", "selector", "capacity"):
                    hyps.append(Hypothesis(cause, title, Verdict.RULED_OUT,
                                           f"No GPU node is blocked by this ({n} checked).", contradicting=[v.ev for v in gpu_nodes]))
                continue
            sole = [v for v in hit if v.blockers == {code}]
            if sole or len(hit) == n:
                hyps.append(Hypothesis(cause, title, Verdict.SUPPORTED, expl, [v.ev for v in hit] + [e_req] + extra, next_check=nxt))
            else:
                others = sorted({b for v in hit for b in v.blockers} - {code})
                hyps.append(Hypothesis(cause, title + " (secondary)", Verdict.POSSIBLE,
                                       expl + f" Those node(s) are also blocked by {', '.join(others)}, so fixing this alone would not help.",
                                       [v.ev for v in hit], next_check=nxt))

        # Conflict: the data says some node fits, yet the pod is unscheduled.
        fits = [v for v in gpu_nodes if not v.blockers]
        if fits:
            names = ", ".join(v.name for v in fits)
            if parsed.insufficient.get(res) and not usage_complete:
                hyps.append(Hypothesis(
                    "gpu.capacity_unobserved_usage", f"insufficient free {res} (usage outside collected namespaces)",
                    Verdict.POSSIBLE,
                    f"The scheduler reports insufficient {res}, but in the collected data node(s) {names} appear to have room. "
                    "Pods in namespaces that were not collected may be using those GPUs.",
                    [v.ev for v in fits] + fs_ids,
                    next_check=f"`kubectl describe node {fits[0].name}` and check Allocated resources for {res}."))
            uncertainty.append(
                f"Node(s) {names} appear able to host the pod in the available data, yet it is unscheduled. Possible reasons: "
                "GPUs used by pods outside the collected data, state that changed after the scheduler's last attempt, "
                "or constraints not evaluated here (pod affinity, topology spread, volumes).")
        return hyps

    def _from_message_only(self, res, parsed: SchedMessage, fs_ids, e_m) -> list[Hypothesis]:
        hyps = []
        if parsed.insufficient.get(res):
            for cause, title in (("gpu.insufficient_capacity", f"insufficient free {res}"),
                                 ("gpu.resource_not_advertised", f"no node advertises {res}")):
                hyps.append(Hypothesis(cause, title, Verdict.POSSIBLE,
                                       f"The scheduler reported 'Insufficient {res}' on {parsed.insufficient[res]} node(s). Without Node "
                                       "objects, a full cluster cannot be told apart from nodes that do not advertise the resource.",
                                       fs_ids + [e_m], next_check="Collect Node objects (`kubectl get nodes -o yaml`)."))
        if parsed.taints:
            hyps.append(Hypothesis("gpu.missing_toleration", "missing toleration for taint " + ", ".join(parsed.taints),
                                   Verdict.POSSIBLE, "The scheduler reported untolerated taint(s) "
                                   + ", ".join(parsed.taints) + "; it is unknown whether those are the GPU nodes.",
                                   fs_ids + [e_m], next_check="Collect Node objects and compare taints with the pod's tolerations."))
        if parsed.selector:
            hyps.append(Hypothesis("gpu.selector_mismatch", "nodeSelector/affinity excludes GPU nodes", Verdict.POSSIBLE,
                                   f"The scheduler reported {parsed.selector} node(s) failing node affinity/selector.",
                                   fs_ids + [e_m], next_check="Collect Node objects and compare labels with the pod's selector."))
        if not hyps:
            hyps.append(Hypothesis("gpu.unknown", "cause unknown", Verdict.UNKNOWN,
                                   "Neither Node objects nor a parseable FailedScheduling Event are available.", [],
                                   next_check="Collect Node objects and the pod's Events."))
        return hyps

    def _recovered(self, cand, rep, res, want, fs, parsed: SchedMessage, e_req, fs_ids, first, last, tools, book) -> Finding:
        e_sched = book.obj(POD, rep, "spec.nodeName / status.conditions[PodScheduled]",
                           f"Pod {meta(rep).get('name')} is scheduled on {(rep.get('spec') or {}).get('nodeName') or '?'}")
        parts = []
        if parsed.insufficient:
            parts.append(", ".join(f"{n} node(s) Insufficient {r}" for r, n in parsed.insufficient.items()))
        if parsed.taints:
            parts.append(", ".join(f"{n} node(s) with untolerated taint {k}" for k, n in parsed.taints.items()))
        if parsed.selector:
            parts.append(f"{parsed.selector} node(s) failing affinity/selector")
        hist = "; ".join(parts) or "no parseable reason"
        h = Hypothesis("gpu.historical", "earlier scheduling failure, since resolved", Verdict.POSSIBLE,
                       f"Earlier FailedScheduling Event(s) reported: {hist}. The pod is scheduled in the current data, "
                       "so the current node state cannot confirm what blocked it then.",
                       fs_ids + [e_sched, e_req], next_check="No action needed unless it recurs; compare with later snapshots.")
        tools.trace.decide("status", "recovered", "Pod has FailedScheduling history but is scheduled now.", [e_sched])
        d = conclude(f"{cand.workload} was temporarily unschedulable", [h])
        when = last.strftime("%Y-%m-%d %H:%M:%SZ") if last else "an unknown time"
        d.summary = (f"{cand.workload} was unschedulable earlier (last FailedScheduling at {when}) "
                     "and its pod(s) are scheduled in the current data.")
        d.uncertainty = ["The current node state cannot confirm what blocked scheduling at the time of the Event."]
        return Finding(cand.workload, cand.subjects, Severity.INFO, Status.RECOVERED,
                       "GPU scheduling failure (recovered)", d, first, last,
                       "pod scheduled after earlier FailedScheduling")

    def _gone(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding:
        s = cand.subjects[0]
        events = tools.call("list_events", kind="Pod", namespace=s.namespace, name=s.name)
        fs = [e for e in events if e.reason == "FailedScheduling"]
        fs_ids = [book.event(e) for e in fs[-2:]]
        e_m = book.missing(f"Pod {s.name} no longer exists in this source.", POD, s.namespace, s.name)
        h = Hypothesis("gpu.historical", "pod was unschedulable, then removed", Verdict.POSSIBLE,
                       "FailedScheduling Event(s) mention a GPU resource for a pod that no longer exists "
                       "(scaled down, replaced or evicted).", fs_ids + [e_m],
                       next_check="Check whether the owning workload now has all replicas scheduled.")
        tools.trace.decide("status", "gone", "Events reference a pod that is absent.", [e_m])
        first, last = span(fs)
        return Finding(cand.workload, cand.subjects, Severity.INFO, Status.GONE, "GPU scheduling failure (pod gone)",
                       conclude(f"{cand.workload} is gone", [h]), first, last, "pod no longer exists")
