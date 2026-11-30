"""Read-only Kubernetes API adapter (list, watch, pod logs). No write verbs exist here."""

from __future__ import annotations

import json
from typing import Iterator

from .engine import ApiError, Resource


REQUEST_TIMEOUT = (5, 60)  # (connect, read) seconds for list/log calls


class KubeApi:
    def __init__(self, context: str | None = None, kubeconfig: str | None = None):
        try:
            from kubernetes import client, config, watch
        except ImportError as e:  # pragma: no cover
            raise SystemExit("live mode needs the 'kubernetes' package: pip install 'llmd-pulse[live]'") from e
        self._client, self._watch = client, watch
        try:
            config.load_kube_config(config_file=kubeconfig, context=context)
        except config.ConfigException:
            config.load_incluster_config()
        self.core = client.CoreV1Api()
        self.apps = client.AppsV1Api()
        self.custom = client.CustomObjectsApi()
        self._version: dict[str, str] = {}

    def context_name(self, context: str | None) -> str:
        from kubernetes import config
        try:
            _, active = config.list_kube_config_contexts()
            return context or active.get("name", "cluster")
        except Exception:  # in-cluster
            return context or "in-cluster"

    def _call(self, res: Resource, ns: str | None, version: str):
        g, plural = res.gk[0], res.plural
        if g == "":
            fn = {
                ("pods", True): self.core.list_namespaced_pod, ("pods", False): self.core.list_pod_for_all_namespaces,
                ("events", True): self.core.list_namespaced_event, ("events", False): self.core.list_event_for_all_namespaces,
                ("services", True): self.core.list_namespaced_service, ("services", False): self.core.list_service_for_all_namespaces,
                ("nodes", False): self.core.list_node,
            }[(plural, ns is not None)]
            return fn, ({"namespace": ns} if ns else {})
        if g == "apps":
            snake = {"deployments": "deployment", "replicasets": "replica_set", "statefulsets": "stateful_set"}[plural]
            fn = getattr(self.apps, f"list_namespaced_{snake}" if ns else f"list_{snake}_for_all_namespaces")
            return fn, ({"namespace": ns} if ns else {})
        if ns:
            return self.custom.list_namespaced_custom_object, {"group": g, "version": version, "namespace": ns, "plural": plural}
        if res.namespaced:
            return self.custom.list_custom_object_for_all_namespaces, {"group": g, "version": version, "resource_plural": plural}
        return self.custom.list_cluster_custom_object, {"group": g, "version": version, "plural": plural}

    def _api_version(self, res: Resource, version: str) -> str:
        return f"{res.gk[0]}/{version}" if res.gk[0] else version

    def list(self, res: Resource, namespace: str | None) -> tuple[list[dict], str]:
        versions = [self._version[res.plural + res.gk[0]]] if (res.plural + res.gk[0]) in self._version else list(res.versions)
        last: ApiError | None = None
        for v in versions:
            fn, kw = self._call(res, namespace, v)
            try:
                resp = fn(**kw, _preload_content=False, _request_timeout=REQUEST_TIMEOUT)
            except self._client.ApiException as e:
                last = ApiError(e.status, e.reason or "")
                if e.status == 404:
                    continue
                raise last from e
            except Exception as e:  # urllib3 transport errors are not ConnectionError subclasses
                raise ConnectionError(f"{type(e).__name__}: {e}") from e
            data = json.loads(resp.data)
            self._version[res.plural + res.gk[0]] = v
            av = self._api_version(res, v)
            items = data.get("items") or []
            for it in items:
                it.setdefault("kind", res.kind)
                it.setdefault("apiVersion", av)
            return items, (data.get("metadata") or {}).get("resourceVersion", "")
        raise last or ApiError(404, "not found")

    def watch(self, res: Resource, namespace: str | None, resource_version: str | None,
              timeout_seconds: int) -> Iterator[tuple[str, dict]]:
        v = self._version.get(res.plural + res.gk[0], res.versions[0])
        fn, kw = self._call(res, namespace, v)
        av = self._api_version(res, v)
        w = self._watch.Watch()
        try:
            for ev in w.stream(fn, resource_version=resource_version, timeout_seconds=timeout_seconds,
                               allow_watch_bookmarks=True, _request_timeout=(5, timeout_seconds + 30), **kw):
                obj = ev.get("raw_object") or {}
                if ev.get("type") != "ERROR":
                    obj.setdefault("kind", res.kind)
                    obj.setdefault("apiVersion", av)
                yield ev.get("type"), obj
        except self._client.ApiException as e:
            raise ApiError(e.status, e.reason or "") from e
        except Exception as e:  # urllib3/protocol errors -> treat as disconnect
            if isinstance(e, ApiError):
                raise
            raise ConnectionError(str(e)) from e
        finally:
            w.stop()

    def read_log(self, namespace: str, pod: str, container: str, previous: bool,
                 tail_lines: int, limit_bytes: int) -> str:
        try:
            resp = self.core.read_namespaced_pod_log(pod, namespace, container=container, previous=previous,
                                                     tail_lines=tail_lines, limit_bytes=limit_bytes,
                                                     _preload_content=False, _request_timeout=REQUEST_TIMEOUT)
        except self._client.ApiException as e:
            raise ApiError(e.status, e.reason or "") from e
        except Exception as e:
            raise ConnectionError(f"{type(e).__name__}: {e}") from e
        return resp.data.decode("utf-8", "replace")
