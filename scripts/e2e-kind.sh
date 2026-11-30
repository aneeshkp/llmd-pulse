#!/usr/bin/env bash
# Live end-to-end check in a throwaway kind cluster.
#
# - fakes 2 GPUs on a worker via the node status extended-resource mechanism
#   (https://kubernetes.io/docs/tasks/administer-cluster/extended-resource-node/)
# - taints that worker sku=gpu:NoSchedule and deploys a GPU pod without the toleration
# - runs llmd-pulse as the least-privilege ServiceAccount from deploy/rbac.yaml
# - expects gpu.missing_toleration, then applies the toleration and expects recovery via watches
#
# Usage: scripts/e2e-kind.sh [--keep]
set -euo pipefail
CLUSTER=llmd-pulse-e2e
CTX=kind-$CLUSTER
HERE=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-$HERE/.venv/bin/python}
WORK=$(mktemp -d)
KEEP=${1:-}

# Private kubeconfig: never touch the user's ~/.kube/config or current-context.
export KUBECONFIG="$WORK/admin.kubeconfig"

cleanup() {
  if [[ "$KEEP" == "--keep" ]]; then
    echo "kept cluster $CLUSTER; KUBECONFIG=$KUBECONFIG"
    return
  fi
  kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# Single node: multi-node kind often fails next to other kind clusters (host inotify limits).
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s >/dev/null
k() { kubectl --context "$CTX" "$@"; }

WORKER=$(k get nodes -o name | head -1 | cut -d/ -f2)
k patch node "$WORKER" --subresource=status --type=json \
  -p '[{"op":"add","path":"/status/capacity/nvidia.com~1gpu","value":"2"}]' >/dev/null
k label node "$WORKER" nvidia.com/gpu.present=true --overwrite >/dev/null
k taint node "$WORKER" sku=gpu:NoSchedule --overwrite >/dev/null

k apply -f "$HERE/deploy/rbac.yaml" >/dev/null
k create namespace llm >/dev/null
k -n llm create rolebinding llmd-pulse-read --clusterrole=llmd-pulse-namespace-read \
  --serviceaccount=llmd-pulse:llmd-pulse >/dev/null

cat <<EOF | k apply -f - >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata: {name: qwen-decode, namespace: llm}
spec:
  replicas: 1
  selector: {matchLabels: {app: qwen}}
  template:
    metadata: {labels: {app: qwen}}
    spec:
      containers:
        - name: main
          image: registry.k8s.io/pause:3.10
          resources: {limits: {nvidia.com/gpu: "1", cpu: 100m, memory: 64Mi}}
EOF

# Kubeconfig for the ServiceAccount only (no admin credentials reach llmd-pulse).
TOKEN=$(k -n llmd-pulse create token llmd-pulse --duration=1h)
SERVER=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')
k config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$WORK/ca.crt"
SAKC="$WORK/sa.kubeconfig"
kubectl config --kubeconfig "$SAKC" set-cluster e2e --server "$SERVER" --certificate-authority "$WORK/ca.crt" --embed-certs >/dev/null
kubectl config --kubeconfig "$SAKC" set-credentials sa --token "$TOKEN" >/dev/null
kubectl config --kubeconfig "$SAKC" set-context e2e --cluster e2e --user sa >/dev/null
kubectl config --kubeconfig "$SAKC" use-context e2e >/dev/null

echo "== RBAC sanity (as the ServiceAccount)"
for check in "list pods -n llm" "get pods/log -n llm" "list nodes" "list secrets -n llm" "delete pods -n llm" "create pods/exec -n llm"; do
  printf '  can-i %-24s %s\n' "$check" "$(kubectl --kubeconfig "$SAKC" auth can-i $check 2>/dev/null || true)"
done

echo "== waiting for FailedScheduling"
for _ in $(seq 1 30); do
  k -n llm get events --field-selector reason=FailedScheduling -o name | grep -q . && break; sleep 2
done

echo "== llmd-pulse live --once (as the ServiceAccount)"
"$PY" -m llmd_pulse.cli live --once --kubeconfig "$SAKC" -n llm --cluster kind-e2e --json > "$WORK/once.json"
"$PY" - "$WORK/once.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
gpu = [i for i in d["incidents"] if i["detector"] == "gpu-scheduling"]
assert gpu, "no GPU incident found"
i = gpu[0]
print(f"  {i['status']} {i['workload']}: {i['likely_cause']} (confidence {i['diagnosis']['confidence']})")
assert i["diagnosis"]["primary_cause"] == "gpu.missing_toleration", i["diagnosis"]
assert not i["violations"], i["violations"]
print("  OK: missing toleration diagnosed, trace clean")
EOF

echo "== watching while the toleration is added"
"$PY" - "$SAKC" "$CTX" <<'EOF'
import subprocess, sys, threading, time
from llmd_pulse.agent import assert_clean
from llmd_pulse.live.engine import LiveEngine
from llmd_pulse.live.kube import KubeApi
from llmd_pulse.model import Status

kc, ctx = sys.argv[1], sys.argv[2]
eng = LiveEngine(KubeApi(kubeconfig=kc), "kind-e2e", ["llm"], reconcile_interval=15, watch_timeout=20)
stop = threading.Event()
eng.start(stop)
key = next(i.key for i in eng.incidents if i.detector == "gpu-scheduling" and i.status == Status.ACTIVE)
print("  initial:", next(i.status.value for i in eng.incidents if i.key == key))
subprocess.run(["kubectl", "--context", ctx, "-n", "llm", "patch", "deployment", "qwen-decode", "--type=json", "-p",
                '[{"op":"add","path":"/spec/template/spec/tolerations","value":[{"key":"sku","operator":"Equal","value":"gpu","effect":"NoSchedule"}]}]'],
               check=True, capture_output=True)
deadline = time.time() + 90
status = None
while time.time() < deadline:
    time.sleep(2)
    if eng.dirty:
        eng.evaluate()
    inc = next((i for i in eng.incidents if i.key == key), None)
    status = inc.status if inc else None
    if status in (Status.RECOVERED, Status.GONE):
        break
stop.set()
h = {f"{gk[1]}": (v.connected, v.relists, v.reconnects) for (gk, ns), v in eng.health.items() if gk[1] in ("Pod", "Event", "Node")}
print("  final:", status.value if status else None, "|", inc.status_reason if inc else "")
print("  watch health (connected, relists, reconnects):", h)
fs = [e for e in eng.state.events.values() if e.reason == "FailedScheduling"]
print(f"  FailedScheduling records: {len(fs)} (counts {[e.count for e in fs]})")
assert status == Status.RECOVERED, f"expected recovered, got {status}"
assert_clean(eng.incidents, eng.state)
print("  OK: recovered via watches, traces clean")
EOF
echo "== e2e passed"
