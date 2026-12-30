# syntax=docker/dockerfile:1
# Stasis runtime image. Build from the repository root:
#
#   docker build -f deploy/docker/Dockerfile -t stasis:latest .
#   docker build -f deploy/docker/Dockerfile --build-arg WITH_TUI=0 -t stasis:slim .
#
# Three stages: the C probe + helper, the Nuitka standalone binary, and a minimal runtime that holds
# only the compiled application, the helper and the shared libraries the helper links against.

# ---- 1. eBPF probe and helper -------------------------------------------------------------------
FROM debian:12-slim AS ebpf
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm gcc make libbpf-dev libelf-dev zlib1g-dev libc6-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY ebpf/ ebpf/
RUN make -C ebpf

# ---- 2. Nuitka standalone build -----------------------------------------------------------------
FROM python:3.12-slim-bookworm AS app
ARG WITH_TUI=1
ARG VERSION=0.0.0
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev patchelf ccache \
    && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir nuitka ordered-set zstandard psutil cryptography pyyaml \
    && if [ "$WITH_TUI" = 1 ]; then python -m pip install --no-cache-dir textual; fi
WORKDIR /src
COPY main.py ./
COPY core/ core/
COPY telemetry/ telemetry/
COPY ui/ ui/
RUN set -eu; \
    extra="--nofollow-import-to=ui,textual"; \
    if [ "$WITH_TUI" = 1 ]; then extra="--include-package=ui --include-package=textual --include-package-data=textual --include-package=rich"; fi; \
    python -m nuitka --standalone --assume-yes-for-downloads --remove-output \
        --output-dir=/out --output-filename=stasis \
        --include-package=core --include-package=telemetry --include-package=yaml \
        --nofollow-import-to=pytest,tests,tools,laya,torch,numpy \
        $extra main.py

# ---- 3. runtime ---------------------------------------------------------------------------------
FROM debian:12-slim
ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="Stasis" \
      org.opencontainers.image.description="Kernel-level stasis for rogue AI agents." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="BUSL-1.1"
RUN apt-get update && apt-get install -y --no-install-recommends libbpf1 libelf1 zlib1g libcap2-bin ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=app /out/main.dist/ /opt/stasis/
COPY --from=ebpf /src/ebpf/build/stasis-ebpf /src/ebpf/build/stasis.bpf.o /src/ebpf/build/stasis-hard.bpf.o /src/ebpf/build/stasis-policy.bpf.o /opt/stasis/bin/
COPY policies/ /opt/stasis/policies/
RUN chmod 0750 /opt/stasis/bin/stasis-ebpf \
    && setcap cap_bpf,cap_perfmon+ep /opt/stasis/bin/stasis-ebpf \
    && ln -s /opt/stasis/stasis /usr/local/bin/stasis \
    && install -d -m 0700 /var/lib/stasis/vault /var/lib/stasis/state /etc/stasis

# Root inside the container, but holding only the four capabilities the deployment grants
# (BPF, PERFMON, KILL, SYS_PTRACE): there is no CAP_DAC_OVERRIDE, CAP_SYS_ADMIN or CAP_NET_ADMIN.
# Containers do not give non-root users effective capabilities, so a non-root USER here would leave
# the daemon unable to attach probes or signal agents.
USER 0:0
ENV STASIS_VAULT_DIR=/var/lib/stasis/vault \
    STASIS_LICENSE=/etc/stasis/license.json \
    STASIS_EBPF_NO_SUDO=1 \
    STASIS_EXPORT=stdout,metrics=0.0.0.0:9464 \
    STASIS_SCORER=heuristic \
    HOME=/var/lib/stasis \
    XDG_STATE_HOME=/var/lib/stasis/state
VOLUME ["/var/lib/stasis"]
EXPOSE 9464
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/stasis/stasis", "--healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/stasis/stasis"]
CMD ["--auto-discover", "--ebpf"]
