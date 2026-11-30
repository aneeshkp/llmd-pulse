# LLM-D Pulse container image.
#
#   docker build -t llmd-pulse .
#   docker run --rm -it llmd-pulse demo                                     # TUI needs -it
#   docker run --rm -it -v "$PWD/mg:/data:ro" llmd-pulse offline /data       # must-gather
#   docker run --rm -it -v ~/.kube/config:/home/pulse/.kube/config:ro llmd-pulse live -n llm
#
# In a cluster: deploy/incluster.yaml, then `kubectl -n llmd-pulse exec -it deploy/llmd-pulse -- llmd-pulse live -n llm`.

FROM registry.access.redhat.com/ubi9/python-311:latest AS build
WORKDIR /src
COPY --chown=1001:0 pyproject.toml README.md LICENSE NOTICE ./
COPY --chown=1001:0 src ./src
RUN pip install --no-cache-dir --upgrade pip build && python -m build --wheel --outdir /tmp/dist

# Runtime: ubi-minimal + Python 3.11 only (no compilers), non-root.
FROM registry.access.redhat.com/ubi9/ubi-minimal:latest
LABEL org.opencontainers.image.title="llmd-pulse" \
      org.opencontainers.image.description="Read-only terminal investigator for llm-d deployments (live clusters and must-gather archives)" \
      org.opencontainers.image.source="https://github.com/aneeshkp/llmd-pulse" \
      org.opencontainers.image.licenses="Apache-2.0"

# tar: needed by `kubectl cp` to copy a must-gather into the pod
RUN microdnf install -y --nodocs python3.11 python3.11-pip tar && microdnf clean all
COPY --from=build /tmp/dist/*.whl /tmp/
RUN python3.11 -m venv /opt/pulse \
 && /opt/pulse/bin/pip install --no-cache-dir "$(ls /tmp/*.whl)[live]" \
 && rm -f /tmp/*.whl

ENV PATH=/opt/pulse/bin:$PATH \
    HOME=/home/pulse \
    TERM=xterm-256color \
    COLORTERM=truecolor \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY samples ./samples
COPY LICENSE NOTICE ./
RUN mkdir -p /home/pulse/.kube /data && chown -R 1001:0 /home/pulse /data && chmod -R g=u /home/pulse /data
USER 1001

ENTRYPOINT ["llmd-pulse"]
CMD ["--help"]
