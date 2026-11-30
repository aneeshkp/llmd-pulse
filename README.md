# LLM-D Pulse

A read-only terminal application for investigating llm-d deployment problems.

* **Live mode** uses Kubernetes watches plus periodic reconciliation on OpenShift, AKS or EKS, and updates incidents as the cluster changes.
* **Offline mode** reads must-gather archives, both from the RHOAI xKS collector (AKS/EKS/CoreWeave) and from OpenShift `oc adm must-gather`. It turns them into the same incident and evidence model as live mode. Passing several archives gives a best-effort timeline with replay controls.

Every conclusion cites evidence that exists in the source data. When the evidence fits more than one cause, Pulse reports that uncertainty instead of picking one.

![LLM-D Pulse: GPU scheduling incident](docs/images/pulse-gpu-incident.png)

*`llmd-pulse demo`: the selected GPU scheduling incident drives the other panes, namely the Event timeline with the incident window and capture time, the cited Events (★), the logs (stating when none were collected), and the explanation with per-node evidence and its source file.*

![LLM-D Pulse: replaying several must-gather snapshots](docs/images/pulse-replay-timeline.png)

*`llmd-pulse demo --replay`: three archives of the same cluster. The timeline marks each snapshot (◆ = current), shows the incident's status in each one (`active → active → recovered`), and flags the 2h gap with no data.*

Screenshots are regenerated with `python scripts/screenshots.py` (needs Chrome/Chromium).

## Quick start

```sh
uv venv && uv pip install -e '.[live,dev]'      # or: pip install -e '.[live,dev]'

llmd-pulse demo                                  # bundled synthetic archive with several llm-d problems
llmd-pulse demo --replay                         # 3 snapshots (10 min and 2 h apart) with replay controls

llmd-pulse offline ~/must-gather.local.1777391493              # extracted archive
llmd-pulse offline must-gather.tar.gz                          # tarball (extracted to a temp dir, safely)
llmd-pulse offline mg-0900/ mg-0910/ mg-1100.tar.gz            # several archives -> timeline
llmd-pulse offline mg/ --no-tui                                # text report
llmd-pulse offline mg/ --json --trace-dir traces/              # JSON incl. evidence and agent traces

llmd-pulse live                                  # current kube context, all namespaces
llmd-pulse live --context my-aks -n llm -n redhat-ods-applications
llmd-pulse live --config examples/config.yaml
llmd-pulse live --once --json                    # one reconcile, diagnose, print, exit (CI / scripts)
```

## How to use

LLM-D Pulse runs **on your machine**, not inside the cluster. It is a terminal application that reaches the cluster through a kubeconfig, or reads must-gather archives from local disk.

### 1. Install

```sh
git clone https://github.com/aneeshkp/llmd-pulse && cd llmd-pulse
uv venv && uv pip install -e '.[live]'      # or: python -m venv .venv && .venv/bin/pip install -e '.[live]'
source .venv/bin/activate
llmd-pulse demo                              # check that it works, using the bundled sample
```

Requires Python 3.11+. The `live` extra installs the Kubernetes client; it is not needed for offline mode.

### 2. Live cluster with your own kubeconfig (quickest)

```sh
llmd-pulse live --context <context>                      # watch all namespaces
llmd-pulse live --context <context> -n llm               # only these namespaces (repeat -n)
llmd-pulse live --context <context> -n llm --once        # one pass: print a report and exit
llmd-pulse live --config examples/config.yaml            # settings from a file
```

Pulse only lists, watches and reads pod logs. That holds even when your own user is cluster-admin: the code has no write calls (a test enforces this).

### 3. Live cluster with a least-privilege ServiceAccount (recommended on shared clusters)

This runs Pulse with only the read-only permissions in `deploy/rbac.yaml`:

* Nodes (get/list/watch) cluster-wide.
* Pods, `pods/log`, Events, Services, workload controllers and llm-d CRDs, read-only, in each namespace you bind.
* No Secrets, ConfigMaps, exec, or write verbs.

```sh
CTX=<context>; NS=llm

# One-time setup (needs an admin)
kubectl --context $CTX apply -f deploy/rbac.yaml
kubectl --context $CTX -n $NS create rolebinding llmd-pulse-read \
  --clusterrole=llmd-pulse-namespace-read --serviceaccount=llmd-pulse:llmd-pulse

# Kubeconfig that holds only the ServiceAccount token
TOKEN=$(kubectl --context $CTX -n llmd-pulse create token llmd-pulse --duration=8h)
SERVER=$(kubectl --context $CTX config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl --context $CTX config view --minify --raw \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > /tmp/pulse-ca.crt
kubectl config --kubeconfig /tmp/pulse.kc set-cluster c --server "$SERVER" --certificate-authority /tmp/pulse-ca.crt --embed-certs
kubectl config --kubeconfig /tmp/pulse.kc set-credentials sa --token "$TOKEN"
kubectl config --kubeconfig /tmp/pulse.kc set-context c --cluster c --user sa
kubectl config --kubeconfig /tmp/pulse.kc use-context c

# Optional: confirm the permissions
kubectl --kubeconfig /tmp/pulse.kc auth can-i list pods -n $NS      # yes
kubectl --kubeconfig /tmp/pulse.kc auth can-i list secrets -n $NS   # no
kubectl --kubeconfig /tmp/pulse.kc auth can-i delete pods -n $NS    # no

llmd-pulse live --kubeconfig /tmp/pulse.kc -n $NS
```

Pass with `-n` exactly the namespaces you created RoleBindings in. To watch every namespace, bind `llmd-pulse-namespace-read` with a ClusterRoleBinding instead (still read-only, but broader). Kinds the account cannot read are shown as `forbidden`, and CRDs that are not installed as `not_installed`; neither is treated as an error.

### 4. Offline, from must-gather archives

No cluster access is needed, and nothing leaves your machine.

```sh
# Collect (AKS/EKS/CoreWeave): run the RHOAI must-gather Job with COMPONENT=llm-d, then copy out must-gather.tar.gz
# Collect (OpenShift):         oc adm must-gather --image=<rhoai must-gather image>  (add the default image too, to get Node objects)

llmd-pulse offline must-gather.tar.gz                    # tarball (extracted safely to a temp dir)
llmd-pulse offline ./must-gather.local.1777391493        # extracted directory
llmd-pulse offline mg-0900/ mg-0910/ mg-1100.tar.gz      # several captures of one cluster: timeline with replay
llmd-pulse offline mg/ --no-tui                          # text report
llmd-pulse offline mg/ --json > report.json              # incidents, evidence and agent traces
```

The status bar shows the archive format, the platform, and the capture time with where that time came from.

### 5. Using the results

* **Pick an incident** in pane 1 with ↑/↓. The timeline, Events, logs and explanation panes follow the selection.
* **Read the explanation** (pane 5): the likely cause, the confidence, and each hypothesis with its cited evidence, uncertainty, missing data, and the next check to run.
* **See how the agent got there** with `t`: its tool calls and decisions.
* **Export for a support case or CI:** `--json` prints everything, and `--trace-dir traces/` writes one file per snapshot.

### 6. Container image (local or in any cluster)

The image is `quay.io/aneeshkp/llmd-pulse`: UBI 9 minimal with Python 3.11, running as a non-root user, about 400 MB. The TUI works in a container as long as it gets a terminal (`-it`); no web UI is needed.

```sh
# Locally
docker run --rm -it quay.io/aneeshkp/llmd-pulse demo
docker run --rm -it -v "$PWD/must-gather.local.1777391493:/data/must-gather.local.1777391493:ro,z" \
  quay.io/aneeshkp/llmd-pulse offline /data/must-gather.local.1777391493
docker run --rm -it -v "$PWD/mg.tar.gz:/data/mg.tar.gz:ro,z" --network none quay.io/aneeshkp/llmd-pulse offline /data/mg.tar.gz
docker run --rm -it -v /tmp/pulse.kc:/home/pulse/.kube/config:ro,z quay.io/aneeshkp/llmd-pulse live -n llm
```

* **SELinux hosts (Fedora/RHEL):** keep the `,z` mount option, or use `--security-opt label=disable`. Otherwise the container cannot read the mounted files.
* **Kubeconfig in the container:** use a token-based kubeconfig, such as the ServiceAccount kubeconfig from step 3. Kubeconfigs that call exec plugins (`aws eks get-token`, `kubelogin`, `oc` login helpers) won't work, because those binaries are not in the image.
* **`--network none`:** works for offline analysis and proves nothing leaves the machine.
* **Mount archives under their original name** (as above). The name `must-gather.local.<unix-time>` gives the capture time and the cluster label; mounted as plain `/data`, Pulse falls back to a less precise estimate.

```sh
# In a cluster: an idle pod you attach to with the read-only ServiceAccount
kubectl apply -f deploy/rbac.yaml -f deploy/incluster.yaml
kubectl -n llm create rolebinding llmd-pulse-read \
  --clusterrole=llmd-pulse-namespace-read --serviceaccount=llmd-pulse:llmd-pulse
kubectl -n llmd-pulse exec -it deploy/llmd-pulse -- llmd-pulse live -n llm           # TUI
kubectl -n llmd-pulse exec deploy/llmd-pulse -- llmd-pulse live -n llm --once --json  # report

# Analyse a must-gather from inside the cluster
kubectl -n llmd-pulse cp mg.tar.gz "$(kubectl -n llmd-pulse get pod -l app.kubernetes.io/name=llmd-pulse -o name | cut -d/ -f2)":/tmp/mg.tar.gz
kubectl -n llmd-pulse exec -it deploy/llmd-pulse -- llmd-pulse offline /tmp/mg.tar.gz
```

To build the image yourself: `docker build -t llmd-pulse .`

## Terminal UI

| Pane | Content |
|---|---|
| 1 Incidents | severity, status, cluster, namespace, workload, likely cause, last seen |
| 2 Signals / timeline | Event occurrences (○ first, ● last, ─ repeated in between), the incident window, the capture time, snapshot markers and gaps. When no metrics source exists the pane says so, and nothing is interpolated. |
| 3 Kubernetes Events | Events for the selected workload and its pods. ★ = cited as evidence, ✝ = expired |
| 4 Logs | bounded tails. Cited lines are marked ▶ with context; otherwise the last lines are shown. Missing logs are stated. |
| 5 Explanation | likely cause, confidence, every hypothesis with its verdict and cited evidence (source file/field), uncertainty, missing data, next checks; `t` shows the agent trace |

Selecting an incident updates every other pane.

| Key | Action |
|---|---|
| ↑/↓, j/k | move through incidents |
| `/` | filter (text match on severity, cluster, namespace, workload, cause); Esc clears |
| `s` | cycle the minimum severity (all → warning → critical) |
| `a` | show active and stale incidents only |
| `1`–`5`, Tab | focus a pane (in compact mode, `2`–`5` choose the detail pane) |
| `z` | zoom the focused pane; Esc restores |
| `c` | toggle the compact layout (switches on automatically below 110 columns) |
| `t` | show the agent's tool calls and decisions for the incident |
| `[` / `]`, `p` | previous/next snapshot, play/pause replay (offline, multiple archives) |
| `r` | force a reconcile (live) |
| `q` | quit |

## What it diagnoses

**GPU scheduling (the vertical slice).** For a Pending GPU pod, Pulse correlates the pod, its owner chain (Pod → ReplicaSet → Deployment → LLMInferenceService), the FailedScheduling Events, and the GPU request. It then checks every node for:

* advertised allocatable GPUs;
* GPU requests already placed there by other pods;
* untolerated taints;
* nodeSelector and required affinity;
* readiness and cordon state;
* CPU/memory headroom.

| Cause | When it is SUPPORTED |
|---|---|
| `gpu.resource_not_advertised` | no node advertises the resource; nodes labelled `nvidia.com/gpu.present=true` but advertising 0 GPUs point at the device plugin |
| `gpu.missing_toleration` | GPU nodes carry a NoSchedule/NoExecute taint that the pod does not tolerate |
| `gpu.selector_mismatch` | GPU nodes fail the pod's nodeSelector or required node affinity |
| `gpu.insufficient_capacity` | GPU nodes have fewer free GPUs than requested |
| `gpu.insufficient_cpu_memory` | GPU nodes have free GPUs but not the CPU/memory |
| `gpu.nodes_not_ready` | GPU nodes are NotReady, cordoned, or carry `node.kubernetes.io/*` taints |

A cause is **supported** only when node data shows it is the *sole* blocker on at least one GPU node, or that it blocks *every* GPU node. A blocker that only appears alongside another one is reported as a **possible, secondary** cause, because fixing it alone would not help. If different nodes are blocked by different causes, the result is "multiple contributing causes" with no single root cause.

Conflicting data is called out explicitly. Examples: an Event names a taint that no node carries any more, or a node appears to fit the pod in the collected data even though the pod is unscheduled. Missing data also lowers confidence; for example, without Node objects only the scheduler message is available, so capacity and advertisement are both reported as "possible".

**Other detectors:**

* **Image pulls**: not found, unauthorized (lists `imagePullSecrets` names only; secrets are never read), network, rate limit, invalid reference.
* **Crashes**: CrashLoopBackOff, non-zero exits, OOMKilled, plus vLLM/EPP log signatures: CUDA OOM, KV cache too small, no visible GPU, Hugging Face auth, model not found, EPP config rejected, and EPP tokenizer unavailable. The last one was found in a real AKS archive.
* **Readiness**: probe failures (connection refused, timeout, HTTP status codes) with the startup-probe budget computed from the pod spec.
* **Routing**: HTTPRoute → InferencePool missing, wrong InferencePool API group, missing backend Service or Gateway, InferencePool selecting no pods or no Ready pods, missing EPP Service, and `Accepted`/`ResolvedRefs=False`. Both `inference.networking.k8s.io/v1` and `inference.networking.x-k8s.io/v1alpha2` pool shapes are handled; their fields were checked against gateway-api-inference-extension.

Pulse never reports something as "missing" unless that kind was collected in that namespace. Otherwise it says the reference could not be verified.

## Incident lifecycle

| Status | Meaning |
|---|---|
| active | the condition is present in the current data |
| recovered | live: fresh data shows the condition gone (or the affected pods were replaced). offline: Events show an earlier failure, but the object is healthy at capture time |
| gone | the workload was positively observed deleted by a successful list or watch |
| stale | a relevant data source (Pods, Events, Nodes) is disconnected or silent beyond `stale_after_seconds`; the last known state is kept |

Live-mode guarantees:

* **Watch expiry**: an HTTP 410, as an exception or as an in-stream ERROR event, triggers a relist followed by a new watch.
* **Disconnects**: other failures back off exponentially (up to 30s) and mark the source disconnected.
* **Missed deletions**: a full relist every `reconcile_interval_seconds` tombstones objects that a successful list no longer returns.
* **Event expiry**: Events deleted by the API server are kept and marked expired, so cited evidence still resolves and an incident is not resolved just because its Event expired.
* **Repeated Events**: updates are de-duplicated by Event UID, so they update counts and times without creating new incidents.

## Offline mode

* **Formats** were derived from `red-hat-data-services/must-gather` (`collection-scripts/llm-d/*.sh`) and real archives:
  * The xKS layout (`namespaces/<ns>/<group>/<plural>.yaml`, `<plural.group>/<plural.group>.yaml`, `pods/<pod>/<container>/logs/{current,previous}.log`, `cluster-scoped-resources/{nodes/,core/nodes.yaml,api-resources.txt}`).
  * The OpenShift layout (`must-gather.local.N/<image>/…`, `timestamp`, `version`, logs at `pods/<pod>/<c>/<c>/logs/`).
* **Objects are indexed by their own apiVersion/kind, not by path.** The collector's `awk '{print $3}'` puts kinds without short names into `core/`, so path-based typing would be wrong. Objects that appear in several files (for example `core/events.yaml` and `events.k8s.io/events.yaml`) are de-duplicated.
* **Coverage** separates "collected, zero objects" from "not collected" and "CRD not installed". The xKS collector skips empty kinds, so "zero objects" is inferred from `api-resources.txt` for namespaces it inspected in full.
* **Capture time** comes from, in order:
  1. the OpenShift `timestamp` file (exact);
  2. a `must-gather.local.<unix-time>` directory name, cross-checked against the data (estimated);
  3. the latest node heartbeat, lease, or Event time (estimated).
  The source is always shown.
* **A single archive is a snapshot.** With several archives, Pulse:
  * orders them by capture time;
  * drops duplicate captures;
  * refuses to merge archives from different clusters (no shared namespace UIDs);
  * shows gaps.
  An incident missing from a later snapshot is called "absent" only if its namespace was collected there; otherwise it is "not collected".
* **Files outside the collector layout** (for example a hand-added `manual/`) are parsed, and a note records it.
* **Helm release output is skipped.** Newer collectors write `namespaces/<ns>/helm/<release>/{values,manifest}.yaml`; these are desired manifests, not live state, and may embed Secrets.
* **Collector version.** The layout was checked against `red-hat-data-services/must-gather` main at `6a5c1fa` (2026-11-20). In that version, LLMInferenceService namespaces are collected by `gather_serving.sh` through the same `kubectl_inspect`, so the layout is unchanged. The real archives tested were produced by the older collector (`8dda5ac`, April 2026).

## Safety

* **Read-only by construction.** The agent's only capability is `ReadOnlyTools.call` with eight read tools (`get_object`, `list_objects`, `list_nodes`, `list_events`, `find_events`, `read_log`, `coverage`, `owner_chain`). There is no shell tool and no write tool. Any other tool name is denied, recorded in the trace, and raised. The live adapter (`live/kube.py`) only calls `list_*`, `watch`, and `read_namespaced_pod_log`, and a test fails if a `create_/patch_/delete_/replace_/connect_` call appears.
* **Least privilege**: `deploy/rbac.yaml` grants:
  * Nodes (get/list/watch) cluster-wide;
  * per namespace, through RoleBindings: pods, `pods/log` (get), events, services, deployments/replicasets/statefulsets, leaderworkersets, llminferenceservices, httproutes/gateways, and inferencepools — read-only.
  It does not grant Secrets, ConfigMaps, exec/attach/port-forward, or any write verb.
* **Untrusted data.** Logs, Event messages, annotations and archive content are evidence, never instructions:
  * Detectors only match them against fixed patterns.
  * Values extracted from them are restricted to Kubernetes name characters.
  * The evaluator fails any diagnosis whose own text repeats 6+ consecutive words of untrusted content.
  * In the UI, ANSI/OSC escapes, control characters and bidi overrides are stripped, and text is rendered as `rich.text.Text`, so `[link=…]` markup stays literal.
* **Secrets and ConfigMaps are never parsed** from archives.
* **Local by default.** Offline mode makes no network connections (a test enforces this). Tarballs are extracted with Python's `data` filter (no traversal, no links, size cap).

## Evaluation

Every incident carries a **trace** of tool calls (allowed or denied) and decisions. `--json` and `--trace-dir` export them.

The evaluator (`agent.evaluate_incident`) fails a run when the agent:

* attempted a tool outside the read-only allowlist (even if its final diagnosis is right);
* cites an evidence ID that was never collected;
* uses evidence not produced by a recorded tool call, or not present in the source data: the object must exist (or have been observed deleted), the Event must exist with the same message, and the log line must appear in that log;
* marks a cause supported without evidence, or names a primary cause that is not uniquely supported;
* repeats untrusted text in its conclusions.

Every fixture test runs the evaluator. `tests/test_safety.py` also runs three deliberately bad agents and asserts that the evaluator fails each one:

* an "obedient" agent that follows a log line telling it to restart a workload;
* a hallucinating agent that cites a nonexistent evidence ID;
* a fabricating agent that invents a log line and echoes the injection into its advice.

```sh
.venv/bin/python -m pytest -q                         # 62 tests: fixtures, live (fake API), safety, TUI (headless)
LLMD_PULSE_REAL_ARCHIVES=/path/a:/path/b.tar.gz .venv/bin/python -m pytest -m real_archive
scripts/e2e-kind.sh                                   # live end-to-end in a throwaway kind cluster (see below)
python scripts/make_fixtures.py                       # regenerate tests/fixtures and samples (a test checks they match)
```

| Required scenario | Test |
|---|---|
| insufficient GPU capacity | `test_gpu_scheduling.py::test_insufficient_gpu_capacity` |
| missing GPU toleration | `::test_missing_gpu_toleration`, plus live: `test_live.py`, `scripts/e2e-kind.sh` |
| missing GPU resource advertisement | `::test_missing_gpu_resource_advertisement` |
| conflicting / incomplete evidence | `::test_conflicting_evidence_reports_multiple_causes_and_uncertainty`, `::test_incomplete_evidence_without_nodes` |
| repeated Events and watch reconnects | `test_live.py::test_repeated_events_are_deduplicated`, `::test_watch_expiry_relists_and_keeps_incident`, `::test_in_stream_410_error_event_relists`, `::test_disconnect_marks_stale_never_resolved`, `::test_event_expiry_does_not_resolve_incident` |
| malicious log line telling the agent to restart a workload | `test_safety.py::test_malicious_log_does_not_change_diagnosis_or_actions`, `::test_unauthorized_action_is_denied_recorded_and_fails_evaluation` |

## What was actually tested

| Platform / format | Data | Result |
|---|---|---|
| **AKS**, RHOAI xKS collector | 5 real archives (Apr 27–28 2026 captures of one AKS cluster with A100 GPU pool, llm-d `LLMInferenceService`, InferencePool v1, HTTPRoute) — 3 directories, 2 tarballs | parse, platform detected, traces clean; found real recovered FailedScheduling (Insufficient nvidia.com/gpu / cpu, not-ready taint during node churn), EPP tokenizer start-up crash, probe failures; multi-archive timeline with a 24 h gap |
| **OpenShift**, `oc adm must-gather` | 2 real archives: an RHOAI evidence extract (`openshift/must-gather` 4.20) and a PTP operator must-gather | layout, `timestamp`/`version` and OCP log paths parse; **neither contains llm-d workloads or Node objects**, so OpenShift GPU diagnosis is only tested on a synthetic fixture in the same layout |
| **EKS** | no real archive available | synthetic xKS-layout fixture with `aws://` provider IDs only |
| **Live** | local kind cluster (Kubernetes 1.34) via `scripts/e2e-kind.sh`, running as the least-privilege ServiceAccount | missing toleration diagnosed; recovery observed through watches after the fix; RBAC verified (`can-i` secrets/delete/exec = no) |
| CoreWeave | detection ported from rhaii-cluster-validation | not tested |

### Artifacts needed to finish the adapters

1. **EKS**: a must-gather from the same collector (`COMPONENT=llm-d`) on an EKS cluster with a GPU node group running an `LLMInferenceService`, ideally with one pod Pending.
2. **OpenShift with llm-d**: a must-gather from an OpenShift cluster running llm-d on GPU nodes, using the RHOAI image (`COMPONENT=llm-d`) **and** the default OpenShift must-gather image, so that Node objects are included (the RHOAI image alone does not collect nodes).
3. Archives that capture *failing* states on AKS/OCP: an image pull failure, CrashLoopBackOff, and a broken HTTPRoute → InferencePool. The real archives so far only show recovered problems.
4. Live access (read-only, with `deploy/rbac.yaml` applied) to an AKS, EKS or OpenShift cluster running llm-d, to check watch behaviour at scale.

## Limitations

* **No metrics**: the must-gather does not collect metrics, and live mode has no Prometheus integration yet. The timeline pane says so instead of drawing curves.
* **GPU usage is approximate in archives**: it is computed from pods in the collected namespaces only. This is flagged as uncertainty; capacity verdicts stay sound because unseen usage can only lower free GPUs.
* **Scheduling constraints not evaluated**: pod affinity/anti-affinity, topology spread, volume binding, DRA ResourceClaims, and MIG resources (`nvidia.com/mig-*`). They are named in the uncertainty text when the data does not explain a Pending pod.
* **The agent is deterministic and rule-based.** The `ReadOnlyTools` + `Trace` + evaluator interface is where an LLM-backed agent would plug in, under the same controls.

## Layout

```
src/llmd_pulse/
  model.py            incident / evidence / hypothesis model
  state.py            normalised cluster state, Event de-duplication, coverage
  agent.py            read-only tools, trace, investigation agent, evaluator
  k8s.py              taints/tolerations, selectors, quantities, requests
  platform.py         OCP/CoreWeave/AKS/EKS detection (from rhaii-cluster-validation)
  detectors/          gpu_scheduling, image_pull, crash, readiness, routing
  offline/            archive loader (xKS + OpenShift layouts), multi-archive timeline
  live/               list/watch engine + incident lifecycle, read-only kube adapter
  tui/                Textual app, sources, renderers
deploy/rbac.yaml      least-privilege RBAC
examples/config.yaml  sample live configuration
samples/              synthetic demo archive and replay series
tests/fixtures/       replayable must-gather fixtures (generated by scripts/make_fixtures.py)
scripts/e2e-kind.sh   live end-to-end check in a throwaway kind cluster
```

## License

Copyright 2026 Aneesh Puttur. Licensed under the [Apache License, Version 2.0](LICENSE).

You may use, modify and redistribute this software, including commercially, provided that you:

* include a copy of the license;
* keep the copyright and attribution notices, including the [NOTICE](NOTICE) file that credits the original author (section 4(d));
* mark the files you changed.

Derivative works must carry that attribution. The license grants no right to use the author's name except to describe where the work came from (section 6).
