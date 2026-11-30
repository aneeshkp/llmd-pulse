"""Crashing containers (CrashLoopBackOff, non-zero exits, OOMKilled)."""

from __future__ import annotations

import re

from ..agent import Candidate, EvidenceBook, Finding, ReadOnlyTools, conclude
from ..k8s import parse_time
from ..model import Hypothesis, Severity, Status, Verdict
from ..state import POD
from .common import capture_or_now, fetch_pods, group_by_workload, pod_ref, workload_severity

# Fixed signatures for vLLM / llm-d failures. Log text is untrusted: it is only
# matched against these patterns and cited verbatim (sanitised) as evidence.
LOG_SIGNATURES = [
    # Seen in a real AKS archive: EPP started before its tokenizer sidecar was serving.
    ("crash.epp_tokenizer_unavailable", "EPP could not initialise its tokenizer",
     re.compile(r"failed to create UDS tokenizer|tokenizer initialization failed|failed to create tokenizers pool", re.I),
     "Check the tokenizer sidecar's log and readiness; a single restart at startup is usually a start-order race."),
    ("crash.epp_config_invalid", "EPP rejected its scheduler configuration",
     re.compile(r"Failed to parse configuration|plugin instantiation failed|failed to load the configuration", re.I),
     "Check spec.router.scheduler.config in the LLMInferenceService (plugin names and parameters)."),
    ("crash.cuda_oom", "GPU out of memory", re.compile(r"CUDA out of memory|torch\.(cuda\.)?OutOfMemoryError", re.I),
     "Lower --gpu-memory-utilization / --max-model-len, or use a larger GPU / more tensor parallelism."),
    ("crash.kv_cache_too_small", "KV cache too small for max model length",
     re.compile(r"larger than the maximum number of tokens that can be stored in KV cache|No available memory for the cache blocks", re.I),
     "Reduce --max-model-len or raise --gpu-memory-utilization."),
    ("crash.no_gpu_visible", "no GPU visible to the container",
     re.compile(r"No CUDA GPUs are available|Found no NVIDIA driver|CUDA driver version is insufficient|RuntimeError: Failed to infer device type", re.I),
     "Check the GPU request, runtimeClass and device plugin on the node."),
    ("crash.model_auth", "model download not authorised",
     re.compile(r"401 Client Error|GatedRepoError|Access to model .* is restricted|Invalid user token", re.I),
     "Check the Hugging Face token secret referenced by the workload."),
    ("crash.model_not_found", "model repository not found",
     re.compile(r"RepositoryNotFoundError|Repository Not Found|does not appear to have a file named", re.I),
     "Verify the model URI/name in the LLMInferenceService spec."),
    ("crash.port_in_use", "port already in use", re.compile(r"address already in use", re.I),
     "Check for conflicting containers/sidecars binding the same port."),
]

EXIT_CODES = {137: "SIGKILL (often OOM or liveness kill)", 139: "SIGSEGV", 143: "SIGTERM", 1: "generic error", 2: "misuse/argument error"}


def _crashing(pod: dict) -> list[dict]:
    out = []
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        w = ((cs.get("state") or {}).get("waiting") or {}).get("reason")
        term = (cs.get("lastState") or {}).get("terminated") or {}
        cur_term = (cs.get("state") or {}).get("terminated") or {}
        if w == "CrashLoopBackOff" or (cs.get("restartCount", 0) > 0 and (term.get("exitCode") or 0) != 0) \
                or (cur_term and (cur_term.get("exitCode") or 0) != 0):
            out.append(cs)
    return out


class CrashDetector:
    name = "crash"

    def candidates(self, tools: ReadOnlyTools) -> list[Candidate]:
        pods = tools.call("list_objects", group="", kind="Pod")
        return group_by_workload(tools, [p for p in pods if _crashing(p)])

    def investigate(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding | None:
        present = [p for _, p in fetch_pods(tools, cand.subjects) if p is not None]
        crashing = [p for p in present if _crashing(p)]
        if not crashing:
            return None
        rep = crashing[0]
        r = pod_ref(rep)
        hyps: list[Hypothesis] = []
        missing: list[str] = []
        active = False
        first = last = None
        for cs in _crashing(rep):
            name = cs.get("name") or ""
            state = cs.get("state") or {}
            waiting = (state.get("waiting") or {}).get("reason")
            term = (cs.get("lastState") or {}).get("terminated") or state.get("terminated") or {}
            code = term.get("exitCode")
            reason = term.get("reason") or ""
            active = active or waiting == "CrashLoopBackOff" or not cs.get("ready")
            e_cs = book.obj(POD, rep, f"status.containerStatuses[{name}]",
                            f"Container {name}: restarts={cs.get('restartCount', 0)}, state={waiting or next(iter(state), '?')}, "
                            f"last exit {code} {reason}".strip())
            t = parse_time(term.get("finishedAt"))
            if t:
                first = min(first, t) if first else t
                last = max(last, t) if last else t
            if reason == "OOMKilled":
                lim = next((((c.get("resources") or {}).get("limits") or {}).get("memory")
                            for c in (rep.get("spec") or {}).get("containers") or [] if c.get("name") == name), None)
                e_lim = book.obj(POD, rep, f"spec.containers[{name}].resources.limits.memory", f"Container {name} memory limit: {lim or 'none'}")
                hyps.append(Hypothesis("crash.oom_killed", "container OOMKilled (host memory)", Verdict.SUPPORTED,
                                       f"The kernel killed container {name} for exceeding its memory limit.", [e_cs, e_lim],
                                       next_check="Raise the container memory limit or reduce model/server memory use."))
            matched = False
            for which in ("previous", "current"):
                lx = tools.call("read_log", namespace=r.namespace, pod=r.name, container=name, which=which)
                if lx is None:
                    continue
                for cause, title, pat, nxt in LOG_SIGNATURES:  # most specific first; first match wins
                    idx = next((i for i in range(len(lx.lines) - 1, -1, -1) if pat.search(lx.lines[i])), None)
                    if idx is None:
                        continue
                    if cause not in {h.cause for h in hyps}:
                        e_log = book.log(lx, idx, f"{which} log of {name} matches '{title}'")
                        hyps.append(Hypothesis(cause, title, Verdict.SUPPORTED,
                                               f"The {which} log of container {name} contains the '{title}' signature.",
                                               [e_log, e_cs], next_check=nxt))
                    matched = True
                    break
                if matched:
                    break
            if not matched and not any(h.cause == "crash.oom_killed" for h in hyps):
                has_logs = any(tools.state.logs.get((r.namespace, r.name, name, w)) for w in ("previous", "current"))
                if not has_logs:
                    missing.append(f"No logs collected for container {name}.")
                meaning = EXIT_CODES.get(code, "application error") if code is not None else "unknown"
                hyps.append(Hypothesis("crash.unknown", f"container exits with code {code}", Verdict.POSSIBLE,
                                       f"Exit code {code} ({meaning}); no known failure signature in the available log tail.",
                                       [e_cs], next_check=f"Read the previous log: `kubectl logs -n {r.namespace} {r.name} -c {name} --previous`."))
        for h in hyps:
            tools.trace.decide("hypothesis", h.verdict.value, h.cause, h.supporting)
        d = conclude(f"{cand.workload} is crashing", hyps, missing)
        status = Status.ACTIVE if active else Status.RECOVERED
        sev = workload_severity(tools, cand.workload, present) if active else Severity.INFO
        return Finding(cand.workload, cand.subjects, sev, status,
                       f"{len(crashing)} pod(s) restarting" if active else "container restarted earlier (now running)",
                       d, first, last or capture_or_now(tools),
                       "CrashLoopBackOff / failing container" if active else "restarted but currently ready")
