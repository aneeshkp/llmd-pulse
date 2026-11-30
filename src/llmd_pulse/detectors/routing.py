"""Broken HTTPRoute -> InferencePool -> endpoints/EPP references.

InferencePool shapes (verified against kubernetes-sigs/gateway-api-inference-extension):
  inference.networking.k8s.io/v1:      spec.selector.matchLabels, spec.targetPorts[].number,
                                       spec.endpointPickerRef{group,kind=Service,name,port}
  inference.networking.x-k8s.io/v1alpha2: spec.selector (map), spec.targetPortNumber, spec.extensionRef{name}
"""

from __future__ import annotations

from ..agent import Candidate, EvidenceBook, Finding, ReadOnlyTools, conclude
from ..k8s import condition, label_selector_matches, meta
from ..model import Hypothesis, ObjRef, Severity, Status, Verdict
from ..state import GATEWAY, HTTPROUTE, POD, POOL_V1, POOL_X, SERVICE, Coverage

POOL_GROUPS = {POOL_V1[0]: POOL_V1, POOL_X[0]: POOL_X}


def _ref(gk, obj) -> ObjRef:
    md = meta(obj)
    return ObjRef(gk[1], md.get("namespace") or "", md.get("name") or "", gk[0])


def _pool_selector(gk, pool: dict) -> dict:
    sel = (pool.get("spec") or {}).get("selector") or {}
    if gk == POOL_V1:
        return sel
    return {"matchLabels": sel} if sel and "matchLabels" not in sel else sel


def _pool_epp(gk, pool: dict) -> str | None:
    spec = pool.get("spec") or {}
    if gk == POOL_V1:
        ref = spec.get("endpointPickerRef") or {}
        if (ref.get("kind") or "Service") != "Service" or (ref.get("group") or "") != "":
            return None
        return ref.get("name")
    return (spec.get("extensionRef") or {}).get("name")


class RoutingDetector:
    name = "routing"

    def candidates(self, tools: ReadOnlyTools) -> list[Candidate]:
        groups: dict[ObjRef, list[ObjRef]] = {}
        for gk in (HTTPROUTE, POOL_V1, POOL_X):
            for o in tools.call("list_objects", group=gk[0], kind=gk[1]):
                chain = tools.call("owner_chain", obj=o)
                wl = chain[-1] if chain else _ref(gk, o)
                groups.setdefault(wl, []).append(_ref(gk, o))
        return [Candidate(wl, subs) for wl, subs in groups.items()]

    def investigate(self, cand: Candidate, tools: ReadOnlyTools, book: EvidenceBook) -> Finding | None:
        hyps: list[Hypothesis] = []
        missing: list[str] = []
        critical = False
        pools_checked: set[tuple] = set()
        for s in cand.subjects:
            gk = (s.group, s.kind)
            obj = tools.call("get_object", group=s.group, kind=s.kind, namespace=s.namespace, name=s.name)
            if obj is None:
                continue
            if gk == HTTPROUTE:
                critical |= self._route(obj, tools, book, hyps, missing, pools_checked)
            elif (gk, s.namespace, s.name) not in pools_checked:
                pools_checked.add((gk, s.namespace, s.name))
                critical |= self._pool(gk, obj, tools, book, hyps, missing)
        if not any(h.verdict in (Verdict.SUPPORTED, Verdict.POSSIBLE) for h in hyps):
            return None
        for h in hyps:
            tools.trace.decide("hypothesis", h.verdict.value, h.cause, h.supporting)
        supported = any(h.verdict == Verdict.SUPPORTED for h in hyps)
        if supported:
            d = conclude(f"Inference routing for {cand.workload} is broken", hyps, missing)
            sev, title = (Severity.CRITICAL if critical else Severity.WARNING), "inference routing reference broken"
        else:
            d = conclude(f"Inference routing for {cand.workload} could not be verified", hyps, missing)
            sev, title = Severity.INFO, "inference routing not verifiable (data not collected)"
        return Finding(cand.workload, cand.subjects, sev, Status.ACTIVE, title, d,
                       None, tools.state.captured_at.value if tools.state.captured_at else None,
                       "route/pool references do not resolve")

    # ------------------------------------------------------------------
    def _route(self, route, tools, book: EvidenceBook, hyps, missing, pools_checked) -> bool:
        critical = False
        ns = meta(route).get("namespace") or ""
        rname = meta(route).get("name")
        for p in (route.get("spec") or {}).get("parentRefs") or []:
            if (p.get("kind") or "Gateway") != "Gateway" or (p.get("group") or GATEWAY[0]) != GATEWAY[0]:
                continue
            gns = p.get("namespace") or ns
            gw = tools.call("get_object", group=GATEWAY[0], kind="Gateway", namespace=gns, name=p.get("name"))
            if gw is None:
                cov = tools.call("coverage", group=GATEWAY[0], kind="Gateway", namespace=gns)
                if cov in (Coverage.PRESENT, Coverage.EMPTY):
                    e_r = book.obj(HTTPROUTE, route, "spec.parentRefs", f"HTTPRoute {rname} parentRef Gateway {gns}/{p.get('name')}")
                    e_m = book.missing(f"Gateway {gns}/{p.get('name')} not found", GATEWAY, gns, p.get("name") or "")
                    hyps.append(Hypothesis("route.gateway_missing", "parent Gateway missing", Verdict.SUPPORTED,
                                           f"HTTPRoute {rname} attaches to a Gateway that does not exist.", [e_r, e_m],
                                           next_check=f"`kubectl get gateway -n {gns}`"))
                    critical = True
                else:
                    missing.append(f"Gateways in namespace {gns} were not collected; parentRef {p.get('name')} not verified.")
        for i, rule in enumerate((route.get("spec") or {}).get("rules") or []):
            for b in rule.get("backendRefs") or []:
                kind, group = b.get("kind") or "Service", b.get("group") or ""
                bns, bname = b.get("namespace") or ns, b.get("name") or ""
                loc = f"spec.rules[{i}].backendRefs[{bname}]"
                if kind == "InferencePool" and group in POOL_GROUPS:
                    pgk = POOL_GROUPS[group]
                    pool = tools.call("get_object", group=group, kind="InferencePool", namespace=bns, name=bname)
                    if pool is not None:
                        if (pgk, bns, bname) not in pools_checked:
                            pools_checked.add((pgk, bns, bname))
                            critical |= self._pool(pgk, pool, tools, book, hyps, missing)
                        continue
                    e_r = book.obj(HTTPROUTE, route, loc, f"HTTPRoute {rname} backendRef InferencePool {bns}/{bname} (group {group})")
                    other = next(g for g in POOL_GROUPS if g != group)
                    alt = tools.call("get_object", group=other, kind="InferencePool", namespace=bns, name=bname)
                    if alt is not None:
                        e_alt = book.obj(POOL_GROUPS[other], alt, "apiVersion", f"InferencePool {bns}/{bname} exists as {other}")
                        hyps.append(Hypothesis("route.pool_group_mismatch", "backendRef uses the wrong InferencePool API group",
                                               Verdict.SUPPORTED,
                                               f"The route references group {group}, but the pool exists only under {other}.",
                                               [e_r, e_alt], next_check=f"Set backendRefs.group to {other} (or migrate the pool)."))
                        critical = True
                        continue
                    cov = tools.call("coverage", group=group, kind="InferencePool", namespace=bns)
                    e_m = book.missing(f"InferencePool {bns}/{bname} ({group}) not found (coverage: {cov})", pgk, bns, bname)
                    if cov in (Coverage.PRESENT, Coverage.EMPTY, Coverage.NOT_INSTALLED):
                        why = "the InferencePool CRD for that group is not installed" if cov == Coverage.NOT_INSTALLED else "no such pool exists"
                        hyps.append(Hypothesis("route.pool_missing", "referenced InferencePool missing", Verdict.SUPPORTED,
                                               f"HTTPRoute {rname} sends traffic to InferencePool {bname}, but {why}.", [e_r, e_m],
                                               next_check=f"`kubectl get inferencepools.{group} -n {bns}`"))
                        critical = True
                    else:
                        hyps.append(Hypothesis("route.pool_missing", "referenced InferencePool not found", Verdict.POSSIBLE,
                                               f"InferencePool {bname} is not in the data, but pools in {bns} may not have been collected.",
                                               [e_r, e_m], next_check=f"`kubectl get inferencepools.{group} -n {bns}`"))
                        missing.append(f"InferencePools in {bns} were not collected.")
                elif kind == "Service" and group == "":
                    svc = tools.call("get_object", group="", kind="Service", namespace=bns, name=bname)
                    if svc is None and tools.call("coverage", group="", kind="Service", namespace=bns) in (Coverage.PRESENT, Coverage.EMPTY):
                        e_r = book.obj(HTTPROUTE, route, loc, f"HTTPRoute {rname} backendRef Service {bns}/{bname}")
                        e_m = book.missing(f"Service {bns}/{bname} not found", SERVICE, bns, bname)
                        hyps.append(Hypothesis("route.service_missing", "backend Service missing", Verdict.SUPPORTED,
                                               f"HTTPRoute {rname} references Service {bname}, which does not exist.", [e_r, e_m],
                                               next_check=f"`kubectl get svc -n {bns} {bname}`"))
                        critical = True
        backend_hyps = [h for h in hyps if h.cause.startswith("route.") and h.cause != "route.gateway_missing"
                        and h.verdict == Verdict.SUPPORTED]
        for ps in (route.get("status") or {}).get("parents") or []:
            for c in ps.get("conditions") or []:
                if c.get("type") in ("Accepted", "ResolvedRefs") and c.get("status") == "False":
                    e_c = book.obj(HTTPROUTE, route, f"status.parents[].conditions[{c.get('type')}]",
                                   f"HTTPRoute {rname} {c.get('type')}=False reason={c.get('reason') or '-'}")
                    if c.get("type") == "ResolvedRefs" and backend_hyps:
                        for h in backend_hyps:  # corroborates the broken backend; not a separate cause
                            h.supporting.append(e_c)
                        tools.trace.decide("corroboration", "ResolvedRefs=False", "Gateway controller status agrees the backend does not resolve.", [e_c])
                        continue
                    cause = "route.not_accepted" if c.get("type") == "Accepted" else "route.refs_unresolved"
                    hyps.append(Hypothesis(cause, f"route {c.get('type')}=False ({c.get('reason') or 'no reason'})",
                                           Verdict.SUPPORTED, f"The gateway controller reports {c.get('type')}=False for this route.",
                                           [e_c], next_check=f"`kubectl describe httproute -n {ns} {rname}` (status.parents)."))
                    critical = True
        return critical

    def _pool(self, gk, pool, tools, book: EvidenceBook, hyps, missing) -> bool:
        critical = False
        ns, name = meta(pool).get("namespace") or "", meta(pool).get("name") or ""
        sel = _pool_selector(gk, pool)
        pods = tools.call("list_objects", group="", kind="Pod", namespace=ns)
        pod_cov = tools.call("coverage", group="", kind="Pod", namespace=ns)
        matched = [p for p in pods if label_selector_matches(sel, meta(p).get("labels") or {})]
        ready = [p for p in matched if (condition(p, "Ready") or {}).get("status") == "True"]
        sel_txt = ", ".join(f"{k}={v}" for k, v in (sel.get("matchLabels") or {}).items()) or "(empty)"
        e_pool = book.obj(gk, pool, "spec.selector", f"InferencePool {name} selector {sel_txt}; matches {len(matched)} pod(s), {len(ready)} Ready")
        if not sel.get("matchLabels") and not sel.get("matchExpressions"):
            hyps.append(Hypothesis("pool.empty_selector", "InferencePool selector is empty", Verdict.SUPPORTED,
                                   "An empty selector is invalid for an InferencePool.", [e_pool],
                                   next_check=f"`kubectl get inferencepool -n {ns} {name} -o yaml`"))
            critical = True
        elif not matched:
            if pod_cov in (Coverage.PRESENT, Coverage.EMPTY):
                hyps.append(Hypothesis("pool.no_endpoints", "InferencePool selects no pods", Verdict.SUPPORTED,
                                       f"No pod in {ns} carries the labels {sel_txt}.", [e_pool],
                                       next_check=f"`kubectl get pods -n {ns} -l {sel_txt.replace(', ', ',')}`"))
                critical = True
            else:
                missing.append(f"Pods in {ns} were not collected; pool membership not verified.")
        elif not ready:
            ids = [e_pool] + [book.obj(POD, p, "status.conditions[Ready]", f"Pod {meta(p).get('name')} Ready=False") for p in matched[:3]]
            hyps.append(Hypothesis("pool.no_ready_endpoints", "InferencePool has no Ready endpoints", Verdict.SUPPORTED,
                                   f"All {len(matched)} pod(s) selected by the pool are not Ready, so the EPP has no endpoints.",
                                   ids, next_check="See the readiness/crash incidents for these pods."))
            critical = True
        epp = _pool_epp(gk, pool)
        if epp:
            svc = tools.call("get_object", group="", kind="Service", namespace=ns, name=epp)
            if svc is None:
                cov = tools.call("coverage", group="", kind="Service", namespace=ns)
                e_ref = book.obj(gk, pool, "spec.endpointPickerRef" if gk == POOL_V1 else "spec.extensionRef",
                                 f"InferencePool {name} endpoint picker Service {epp}")
                e_m = book.missing(f"Service {ns}/{epp} not found (coverage: {cov})", SERVICE, ns, epp)
                known = cov in (Coverage.PRESENT, Coverage.EMPTY)
                hyps.append(Hypothesis("pool.epp_service_missing", "endpoint picker (EPP) Service missing",
                                       Verdict.SUPPORTED if known else Verdict.POSSIBLE,
                                       f"The pool's endpoint picker Service {epp} is {'absent' if known else 'not in the collected data'}.",
                                       [e_ref, e_m], next_check=f"`kubectl get svc -n {ns} {epp}` and the router-scheduler Deployment."))
                critical |= known
        for ps in (pool.get("status") or {}).get("parents") or []:
            for c in ps.get("conditions") or []:
                if c.get("type") in ("Accepted", "ResolvedRefs") and c.get("status") == "False":
                    e_c = book.obj(gk, pool, f"status.parents[].conditions[{c.get('type')}]",
                                   f"InferencePool {name} {c.get('type')}=False reason={c.get('reason') or '-'}")
                    hyps.append(Hypothesis("pool.refs_unresolved", f"pool {c.get('type')}=False ({c.get('reason') or 'no reason'})",
                                           Verdict.SUPPORTED, "The gateway controller reports the pool is not usable.", [e_c],
                                           next_check=f"`kubectl describe inferencepool -n {ns} {name}`"))
        return critical
