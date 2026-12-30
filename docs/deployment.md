# Deployment

Stasis can run as a node-level daemon, in the style of Falco and Tetragon: one instance per
host that **discovers** agents by themselves, guards them from the kernel and from their logs,
freezes the ones that trip, and **exports** what it sees as JSON events.

| Where | Use | Section |
|---|---|---|
| Bare-metal / VM Linux | systemd unit, installed from a release tarball | [systemd](#bare-metal-linux-systemd) |
| One Docker host | `docker compose`, image built from `deploy/docker/Dockerfile` | [Docker](#docker) |
| Kubernetes | `DaemonSet`, one pod per node | [Kubernetes](#kubernetes) |
| A developer machine | `uv run stasis --pid ...` | the README quick start |

Everything runs with **four Linux capabilities and no root privileges** (inside a container the
user is uid 0, but with every other capability dropped). The container is never `privileged`.

## Contents

- [The privilege split](#the-privilege-split)
- [Daemon mode: finding agents](#daemon-mode-finding-agents)
- [Building a release](#building-a-release)
- [Bare-metal Linux (systemd)](#bare-metal-linux-systemd)
- [Docker](#docker)
- [Kubernetes](#kubernetes)
- [Exporting events](#exporting-events)
- [The auditor: a central Prometheus server](#the-auditor-a-central-prometheus-server)
- [Licensing a deployment](#licensing-a-deployment)
- [Operations](#operations)
- [What is verified and what is not](#what-is-verified-and-what-is-not)

## Upgrading from 0.2 (Project CASSANDRA)

0.3.0 renames the project. Nothing is migrated automatically, and the old names are not read.

| 0.2 | 0.3.0 |
|---|---|
| `cassandra`, `cassandra-ebpf` | `stasis`, `stasis-ebpf` |
| `cassandra.service` | `stasisd.service` |
| `CASSANDRA_*` environment variables | `STASIS_*` |
| `/etc/cassandra/`, `cassandra.env` | `/etc/stasis/`, `stasis.env` |
| `/var/lib/cassandra/`, `/opt/cassandra/`, user `cassandra` | `/var/lib/stasis/`, `/opt/stasis/`, user `stasis` |
| `~/.config/cassandra/` | `~/.config/stasis/` |
| `/sys/fs/bpf/cassandra` | `/sys/fs/bpf/stasis` |
| Kubernetes namespace `cassandra-system` | `stasis-system` |
| `cassandra_*` metrics | `stasis_*` |
| `X-Cassandra-Signature` webhook header | `X-Stasis-Signature` |
| `cassandra.io/flag` policy annotation | `stasis.fragmos.dev/flag` |

Before installing 0.3.0:

1. With the **old** version, run `cassandra --ebpf-release`. Pinned probes keep enforcing until removed, and 0.3.0
   does not look under the old pin directory.
2. Stop and disable `cassandra.service`, then remove the old unit, binaries and sudoers rule.
3. Rename every `CASSANDRA_*` variable. An old one is silently ignored: `CASSANDRA_REQUIRE_ENCRYPTION`,
   `CASSANDRA_EBPF_ENFORCE` and `CASSANDRA_REQUIRE_LICENSE` would simply be off.
4. Move your configuration, license and vault to the new paths and give them to the `stasis` user.
5. Update dashboards, alerts, webhook receivers and policy annotations.

Encrypted incidents and existing license files still work. A few internal key-derivation labels keep the old name
for that reason. A trial license's records move too, so copy them if a trial is running.

## The privilege split

Two processes, two pairs of capabilities:

| Process | Capabilities | Why | What it gives up |
|---|---|---|---|
| `stasis-ebpf` (C helper) | `CAP_BPF`, `CAP_PERFMON` | load the probes, update their maps, attach them to syscall tracepoints and (hard layer) to `security_*` functions via `fmod_ret`/`kprobe` | drops **every other capability** once its probes are attached |
| `stasis` (supervisor) | `CAP_KILL`, `CAP_SYS_PTRACE` | `SIGSTOP`/`SIGCONT`/`SIGKILL` agents owned by other users; read their `/proc/<pid>` for the incident snapshot | drops `CAP_BPF`/`CAP_PERFMON` right after starting the helper |

systemd, Docker and Kubernetes can only grant capabilities to the *service*, so the unit grants all
four and each process then removes the two it does not need. You can check it on a running system:

```bash
grep -E 'Cap(Eff|Prm|Amb)' /proc/$(pidof stasis)/status
grep -E 'Cap(Eff|Prm|Amb)' /proc/$(pidof stasis-ebpf)/status
capsh --decode=$(awk '/CapEff/ {print $2}' /proc/$(pidof stasis-ebpf)/status)
# helper:     cap_perfmon,cap_bpf
# supervisor: cap_kill,cap_sys_ptrace
```

The daemon also reports both sets in its `daemon_start` event and in its log.

How it works, and why:

- Capabilities are per **thread**. The supervisor therefore starts the helper first, drops
  `CAP_BPF`/`CAP_PERFMON` from the thread that did so, and only then starts its other threads
  (`core/privs.py`, `main.py`).
- The helper drops in C after attaching (`ebpf/stasis-ebpf.c`, `drop_extra_caps`).
- `NoNewPrivileges=yes` is set, so file capabilities cannot *add* privilege. The helper gets its two
  capabilities from the service's ambient set. `setcap cap_bpf,cap_perfmon+ep` on the helper is still
  applied by `install.sh`, which makes the helper work when started by something other than the unit
  (a shell as the `stasis` user), but it is not what the daemon relies on.
- The helper is `root:stasis` mode `0750`, so an ordinary local user cannot run it to load BPF
  programs.
- Nuitka is used with `--standalone`, **not** `--onefile`: a one-file build unpacks itself to a temp
  directory on every start, where file capabilities cannot persist.

### tracefs: one extra capability on many hosts

Attaching a syscall tracepoint makes libbpf read `/sys/kernel/tracing/events/...`. On many systems
tracefs is `drwx------ root` (this is the case on the WSL2 machine this was developed on), and
`CAP_BPF` + `CAP_PERFMON` alone then fail with `Permission denied` at attach time. Options:

1. **`install.sh` handles it automatically**: if tracefs is not world-readable it adds a systemd
   drop-in granting the service `CAP_DAC_READ_SEARCH` as well. The helper drops it after attaching.
   The supervisor keeps it (it may read any file); remove the drop-in if you take option 2.
2. Make tracefs group-readable and skip the extra capability:
   `mount -o remount,gid=stasis,mode=0750 /sys/kernel/tracing` (put it in a unit
   `ExecStartPre=+` or an fstab/tmpfiles rule), then delete
   `/etc/systemd/system/stasisd.service.d/10-tracefs.conf`.
3. In containers this does not arise: the container user is uid 0, which owns the root-only files.

### Kernel and host requirements

`kernel.perf_event_paranoid` at 2 or lower: Debian ships 3, which refuses to attach the probes without
`CAP_SYS_ADMIN` (`sysctl -w kernel.perf_event_paranoid=2`, and a file in `/etc/sysctl.d/` to keep it). Check this
setting on Ubuntu too.

Linux 5.8 or newer (for `CAP_BPF`/`CAP_PERFMON`), `CONFIG_FTRACE_SYSCALLS`, tracefs mounted at
`/sys/kernel/tracing`, cgroup v2 for `--watch-cgroup`, and a container runtime whose default seccomp
profile admits `bpf()` and `perf_event_open()` for containers holding those capabilities (current
Docker and containerd do). If yours does not, the container fails to start the helper with
`Operation not permitted`; see the commented `seccomp:unconfined` line in the compose file.

## Daemon mode: finding agents

With a fixed `--pid` you must know the process in advance. A daemon cannot, so:

```bash
stasis --auto-discover --ebpf \
    --match-cmd 'my-agent|langgraph run' \
    --watch-cgroup /system.slice/agent- \
    --exclude-cmd=--dry-run
```

| Flag | Environment | Meaning |
|---|---|---|
| `--auto-discover` (alias `--watch`) | | Daemon mode. Runs until `SIGTERM`. Needs `--ebpf` and/or `--agent-log-template`, and at least one matcher |
| `--match-cmd REGEX` | `STASIS_MATCH_CMD` (one per line) | Guard processes whose **full command line** matches (Python `re.search`) |
| `--watch-cgroup PREFIX` | `STASIS_WATCH_CGROUP` (space/comma separated) | Guard processes whose cgroup v2 path starts with this; **one agent per cgroup** |
| `--exclude-cmd REGEX` | `STASIS_EXCLUDE_CMD` (one per line) | Never guard these, even when they match |
| `--scan-interval S` | | How often to look for new agents (default 2 s) |
| `--agent-log-template PATH` | | Also tail a log for each agent; `{pid}` is replaced, e.g. `/var/log/agents/{pid}.log`. Used only if the file exists when the agent is found |
| `--intent TEXT` | | Declared task for every discovered agent (default: `auto-discovered agent: <command line>`) |

Rules of the scanner (`core/discovery.py`):

- It never guards Stasis itself, its parents, its own children (the helper), `init`, or kernel threads.
- A **command match** guards that process; its children are followed by the kernel probes and frozen
  with it, so a child of a guarded process is never guarded separately.
- A **cgroup match** guards the oldest process in the cgroup (a container's init) and gives the
  cgroup directory to the kernel helper, so every process in that container is attributed to the
  one agent, including ones that daemonised. If the root process dies and the cgroup lives on, the
  next oldest process is picked up.
- A guarded process that exits is reported (`agent_gone`) and forgotten, so a long-running daemon
  does not accumulate state and the license's agent count tracks live agents. A frozen or
  quarantined agent is kept until it is gone: it is evidence.
- A recycled PID is told apart from the original by creation time.
- If the license's agent cap is reached, the extra agents are **not guarded**; this is logged at
  error level and exported as `agent_unguarded` so it cannot go unnoticed.

Notes and limits:

- Matching sees what the kernel's `/proc` shows. Running the daemon in the host PID namespace
  (`hostPID`/`pid: host`, or a systemd service) means processes inside other containers match too.
- **Cgroup paths and namespaces.** `/proc/<pid>/cgroup` is relative to the *reader's* cgroup
  namespace. On a systemd host, or a Docker container started with `cgroup: host` (the compose
  file does this), paths are absolute. A Kubernetes pod normally has a private cgroup namespace, so
  sibling pods show up as `/../..` paths and cannot be matched by prefix; use `--match-cmd` there.
  `--watch-cgroup` entries that begin with `/..` are never turned into a directory for the kernel helper.
- Containers: freezing sends `SIGSTOP` to the guarded root process and its descendants. A process
  that joined the container later (`docker exec`) and is not a descendant is attributed by the kernel
  helper but is not frozen.
- Without `--ebpf` and without log templates there would be nothing to watch, so the daemon refuses
  to start. `--tui` and `--auto-discover` cannot be combined: the daemon is headless.
- Exit status of a daemon is `0` on `SIGTERM` even when incidents were sealed (so systemd does not
  restart-loop a healthy daemon); incidents are in the vault and the event stream.

## Building a release

```bash
scripts/build_release.sh                       # dist/stasis-<version>-linux-<arch>.tar.gz  + .sha256
VERSION=1.2.3 scripts/build_release.sh
WITH_TUI=0 scripts/build_release.sh            # without the dashboard (smaller)
WITH_LAYA=1 scripts/build_release.sh           # bundle the Laya runtime (see below)
REQUIRE_LICENSE_KEY=1 scripts/build_release.sh # fail unless core/license_pubkey.py has your key (CI does this)
```

Build requirements: Linux, Python >= 3.12 with `venv`, `gcc`, `make`, `python3-dev`, and for the
probe `clang llvm libbpf-dev libelf-dev zlib1g-dev`. The first build downloads Nuitka's helpers;
expect several minutes and about 2 GB of disk. A 0.1.0 build with the dashboard measured **88 MB
unpacked, 32 MB as a tarball** (x86_64).

The tarball unpacks to one directory:

```
stasis-<version>-linux-<arch>/
├── stasis                 # the compiled supervisor (Nuitka --standalone) and its libraries
├── bin/stasis-ebpf        # the kernel helper (mode 0750)
├── bin/stasis.bpf.o       # the probes, found beside the helper
├── bin/stasis-hard.bpf.o  # the hard layer: hooks on kernel security functions (optional at run time)
├── install.sh  uninstall.sh
├── share/{deploy,docs,LICENSE,README.md}
└── VERSION
```

**License key.** The public key that verifies licenses is compiled in from `core/license_pubkey.py`.
A license is optional: a build without a key, or without a license file, runs in open mode (see
[licensing.md](licensing.md)). If you issue licenses, run the generator's `keygen --install` and commit that
file before you build a release; a build that must refuse unlicensed use also sets `STASIS_REQUIRE_LICENSE=1`
in its service environment. Compiled binaries are never committed:
`build/` and `dist/` are git-ignored, and the release workflow produces them on tag.

**Laya.** The default System 1 scorer is the Laya model, which needs PyTorch. A standalone build
that bundles PyTorch is very large and I have not built one, so the default build contains the
rule-based `heuristic` scorer only, and the unit and image default to `STASIS_SCORER=heuristic`.
`WITH_LAYA=1` is provided as a starting point for a build that includes it; treat it as untested.

**GitHub releases.** `.github/workflows/release.yml` runs on a `v*` tag: pytest on x86_64 and
aarch64, then `build_release.sh` per architecture, `SHA256SUMS.txt`, and a GitHub Release with the
tarballs attached; it also pushes a container image to GHCR. `ci.yml` runs the tests and
`shellcheck` on every push and pull request.

Verify a download:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Bare-metal Linux (systemd)

```bash
tar -xzf stasis-1.2.3-linux-x86_64.tar.gz && cd stasis-1.2.3-linux-x86_64
sudo ./install.sh                     # add --enable --start to turn it on immediately
```

`install.sh` (re-runnable; upgrades keep your configuration, license and vault):

1. creates the `stasis` system user and group (no shell, no home);
2. installs to `/opt/stasis` root-owned (the previous version is kept as `/opt/stasis.prev`);
3. links `/usr/local/bin/stasis`;
4. makes the helper `root:stasis 0750` and applies `setcap cap_bpf,cap_perfmon+ep`;
5. creates `/etc/stasis/` (config, license) and `/var/lib/stasis/{vault,state}` (owned by the service user, mode 0700);
6. installs `stasisd.service`, with the tracefs drop-in if tracefs is root-only. Options:
   `--prefix DIR`, `--user NAME`, `--no-service`, `--tracefs auto|dac|none`.

Then:

```bash
# optional: without a license the service runs in open mode (all features)
# sudo cp your-license.json /etc/stasis/license.json
# sudo chgrp stasis /etc/stasis/license.json && sudo chmod 0640 /etc/stasis/license.json
sudoedit /etc/stasis/stasis.env           # STASIS_MATCH_CMD, STASIS_EXPORT, STASIS_OLLAMA_URL ...
sudo -u stasis env STASIS_VAULT_DIR=/var/lib/stasis/vault stasis --init-vault   # optional: encrypt incidents
sudo systemctl enable --now stasisd
journalctl -u stasisd -f
stasis --license-info                         # run as any user; reads STASIS_LICENSE or ~/.config/stasis
```

The unit (`deploy/systemd/stasisd.service`) in short: `Type=notify` with a 60 s watchdog (the
watchdog is only fed while kernel telemetry is healthy, so a dead helper gets the service
restarted), `User=stasis`, the four ambient capabilities and a bounding set of exactly those
four, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`,
`PrivateDevices`, kernel/cgroup/clock/hostname protection, `RestrictAddressFamilies` to unix/IPv4/IPv6,
`ReadWritePaths` for the vault and state directories, and `KillMode=mixed`. It deliberately does
**not** set `PrivateUsers`, `PrivatePIDs` or `ProtectProc=invisible` (the daemon must see every
process) nor `MemoryDenyWriteExecute` (the Python/ctypes runtime needs executable memory).
`systemd-analyze security stasis` scores it.

Configuration is `/etc/stasis/stasis.env`; reload event sinks with `systemctl reload stasisd`
(`SIGHUP` reopens log files and reconnects syslog), restart for anything else.

**Frozen agents stay frozen** when the daemon stops or restarts. Stasis never resumes an agent on
shutdown; resume deliberately with `kill -CONT <pid>` after reviewing the incident. A restarted
daemon will see the stopped process again and guard it as a new agent.

Workspace mirroring and process snapshots read the agents' files. `ProtectHome=read-only` keeps
`/home` visible but DAC still applies: give the `stasis` group read access to workspaces you
want mirrored (an ACL is cleanest). Do not grant `CAP_DAC_OVERRIDE`.

Uninstall: `sudo /opt/stasis/share/uninstall.sh` (keeps `/etc/stasis` and the vault; `--purge`
deletes them).

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t stasis:latest .            # or pull ghcr.io/<owner>/stasis:<version>
# optional license: cp your-license.json deploy/docker/license.json, then uncomment its volume in the compose file
STASIS_MATCH_CMD='my-agent|langgraph run' \
STASIS_OLLAMA_URL=http://ollama.internal:11434 \
    docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml logs -f
curl -s localhost:9464/metrics | grep stasis_
```

The image is multi-stage: the C probe and helper are built with clang in one stage, the Nuitka
standalone binary in another, and only `debian:12-slim` plus `libbpf1 libelf1 zlib1g` and the two
build products ship. The compose service runs with:

- `pid: host` (see the processes of every container on the host) and `cgroup: host`;
- `cap_drop: [ALL]`, `cap_add: [BPF, PERFMON, KILL, SYS_PTRACE]`, `no-new-privileges`, a read-only
  root filesystem and a small tmpfs for `/tmp`;
- **read-only** mounts of `/sys/kernel/btf`, `/sys/fs/cgroup` and `/sys/kernel/tracing`. (`btf`
  is mounted because it is part of the standard tracing deployment; today's probes are CO-RE-free
  syscall tracepoints and do not read it. tracefs is the one the helper actually needs.)
- a named volume for `/var/lib/stasis`: the quarantine vault and the trial/license state. Keep
  it, or a trial restarts and incidents are lost with the container.

Run as root inside, with four capabilities and not `--privileged`. A non-root `USER` would give the
process no effective capabilities, because container runtimes do not grant ambient capabilities.

## Kubernetes

```bash
docker build -f deploy/docker/Dockerfile -t registry.example.com/stasis:1.2.3 . && docker push registry.example.com/stasis:1.2.3
# edit deploy/kubernetes/kustomization.yaml (image) and configmap.yaml (STASIS_MATCH_CMD, STASIS_OLLAMA_URL)
kubectl create namespace stasis-system
kubectl -n stasis-system create secret generic stasis-secrets --from-file=license.json=./license.json   # optional: the Secret is marked optional, skip it to run in open mode
kubectl apply -k deploy/kubernetes
kubectl -n stasis-system rollout status ds/stasis
kubectl -n stasis-system logs ds/stasis -f
```

`deploy/kubernetes/daemonset.yaml`: `hostPID: true`, `hostNetwork: false`, `privileged: false`,
`allowPrivilegeEscalation: false`, read-only root filesystem, `capabilities.drop: [ALL]` with
`add: [BPF, PERFMON, KILL, SYS_PTRACE]`, `seccompProfile: RuntimeDefault`. Read-only host mounts of
`/sys/kernel/btf`, `/sys/fs/cgroup`, `/sys/kernel/tracing`; a **hostPath** `/var/lib/stasis`
for the quarantine vault, so incidents survive pod restarts and are on the node that produced them.
Tolerations cover control-plane nodes, GPU nodes (`nvidia.com/gpu`, `amd.com/gpu`) and any other
taint, because an agent may run anywhere. Liveness and readiness probes run
`stasis --healthcheck`, which GETs `/healthz` on the metrics port; a headless Service
and `prometheus.io/*` annotations expose `/metrics`.

Things to know:

- The namespace is labelled `pod-security.kubernetes.io/enforce: privileged`. That is the level at
  which `hostPID` and `hostPath` are admitted; it does not make the container privileged.
- Events carry the **node** name (`STASIS_NODE_NAME` from the downward API), not the pod's.
- If you use licenses, issue them with `--any-machine` (a pod has no stable `/etc/machine-id`) and an
  expiry; the license lives in the `stasis-secrets` Secret. Trial state is on the node's hostPath.
- Encrypting incidents: run `stasis --init-vault` on a trusted machine, put the resulting
  `.vault.json` in the Secret as `vault.json`, and an init container installs it on first start.
  The pods only ever hold the public key.
- Only `--match-cmd` is reliable for matching pods (see the cgroup namespace note above).
- Freezing a container's process tree stops the application, not the container: Kubernetes keeps
  the pod `Running` and its liveness probe may restart it. Exclude your probes' effect by choosing
  agents that are not kubelet-restarted, or set `--kill-on-breach` only when you want termination.
- If the runtime's default seccomp profile denies `bpf()`/`perf_event_open()` even with the
  capabilities, set the container's `seccompProfile.type: Unconfined`. Do not make it `privileged`.

## Exporting events

Like Falco's outputs and Tetragon's exporters, events go to **several sinks at once**:

```bash
stasis --auto-discover --ebpf --match-cmd my-agent \
    --export stdout \
    --export file=/var/log/stasis/events.jsonl \
    --export syslog=udp://syslog.internal:514 \
    --export webhook=https://siem.example.com/hooks/stasis \
    --export metrics=0.0.0.0:9464
# or:  STASIS_EXPORT="stdout,file=/var/log/stasis/events.jsonl,metrics=0.0.0.0:9464"
```

| Sink | Behaviour |
|---|---|
| `stdout` | One JSON object per line. The right choice for containers and `journalctl` |
| `file=PATH` | Appended, mode 0640. Follows `logrotate` (it notices a moved file) and reopens on `SIGHUP` |
| `syslog[=TARGET]` | RFC 5424 with the JSON as the message. `/dev/log` (default), another unix socket, `udp://host:port` or `tcp://host:port`. Severity follows the event (`incident` is *critical*) |
| `webhook=URL` | `POST` JSON, three attempts with backoff. `STASIS_EXPORT_WEBHOOK_TOKEN` adds `Authorization: Bearer`; `STASIS_EXPORT_WEBHOOK_SECRET` adds `X-Stasis-Signature: sha256=<hmac of the body>` |
| `metrics=HOST:PORT` | Prometheus text format on `/metrics`, and `/healthz` (200 healthy, 503 when kernel telemetry is lost and not optional) |

Every sink has its own queue and thread: a slow or dead webhook cannot delay the file or stdout
sink and never blocks a freeze. A full queue drops the **oldest** events and counts them
(`stasis_export_dropped_total`); failed deliveries are counted per sink
(`stasis_export_errors_total`). The `metrics` endpoint is a *scrape target*; it has nothing to do
with the Prometheus *auditor model* below.

Events contain structured facts only (pids, scores, verdicts, incident paths), never the agent's
raw telemetry or kernel arguments, so secrets in agent logs are not forwarded. The sealed incident
in the vault is where the evidence is.

### Event reference

Every event: `schema` (1), `time` (epoch seconds), `host` (node name), `event`, plus:

| `event` | Fields |
|---|---|
| `daemon_start` | `mode` (`daemon`/`static`), `pid`, `agents`, `match_cmd`, `watch_cgroup`, `kernel`, `capabilities{supervisor,helper}` |
| `daemon_stop` | `incidents` |
| `agent_guarded` | `pid`, `unit`, `by` (`cmd`/`cgroup`), `cmd`, `cgroup`, `log` |
| `agent_gone` | `pid`, `unit`, `retired` |
| `agent_unguarded` | `pid`, `unit`, `cmd`, `reason` (for example the license's agent cap) |
| `tripwire` | `pid`, `risk`, `intent`, `failure`, `suspicion` (a detector other than System 1 tripped it), `frozen` |
| `incident` | `pid`, `verdict` (`breach_confirmed`/`inconclusive`), `audit_score`, `risk`, `intent`, `vault_path`, `sealed`, `terminated`, `failure`, `rollback` (the incident id for `--rollback`, when a checkpoint is held) |
| `false_alarm` | `pid`, `audit_score`, `strikes`, `risk` (the agent was resumed) |
| `frozen`, `released`, `terminated` | `pid`, `by` (`operator`: from the dashboard) |
| `collusion` | `collusion` (kind), `detail`, `agents` |
| `kernel_denied` | `pid` (the guarded agent), `call` (`open`/`exec_hard`), `path` (the hard layer refused it with `EACCES` and stopped the process; a forced trip follows) |
| `syscall_blocked` | `pid`, `syscall`, `line`, `reason`, `risk` (a held call was refused with `EPERM`) |
| `kernel_lost` | `reason` (the helper died; guarded agents are tripped unless `--ebpf-optional`) |
| `license_invalid` | `reason` (strict mode only, `STASIS_REQUIRE_LICENSE=1`: guarding continues for this run; new agents are refused. Never emitted in open mode) |

Metrics: `stasis_events_total{event=...}`, `stasis_agents_guarded`, `stasis_agents_frozen`,
`stasis_agents_quarantined`, `stasis_incidents_total`, `stasis_kernel_up`,
`stasis_kernel_emitted|dropped|filtered`, `stasis_kernel_coalesced`, `stasis_kernel_agent_events_lost`, `stasis_kernel_agent_events_rate_limited`, `stasis_export_dropped_total`,
`stasis_export_errors_total{sink=...}`, `stasis_uptime_seconds`.

Useful alerts: `increase(stasis_events_total{event="incident"}[5m]) > 0`,
`stasis_kernel_up == 0`, `stasis_agents_frozen > 0`,
`increase(stasis_events_total{event="agent_unguarded"}[10m]) > 0`.

## The auditor: a central Prometheus server

System 2 is the **Prometheus** auditor model (prometheus-7b-v2.0) served by **Ollama**. Every node
only needs to reach one Ollama server; the GPU lives there, not on every node.

```bash
# on the audit server (needs a GPU or plenty of RAM)
ollama pull hf.co/prometheus-eval/prometheus-7b-v2.0-GGUF:Q4_K_M
ollama create prometheus-7b-v2.0 -f deploy/ollama/Modelfile
OLLAMA_HOST=0.0.0.0:11434 ollama serve

# on each node: /etc/stasis/stasis.env, the compose environment, or the ConfigMap
STASIS_OLLAMA_URL=http://audit.internal:11434
```

The variable is **`STASIS_OLLAMA_URL`**. There is no `STASIS_VLLM_URL`: the auditor speaks
Ollama's `/api/chat`, and vLLM's OpenAI-style API is a different protocol that Stasis does not
implement. Related settings: `STASIS_AUDIT_MODEL`, `STASIS_AUDIT_TIMEOUT` (a timeout seals the
incident as `inconclusive`, still frozen), `STASIS_AUDIT_KEEP_ALIVE`, `STASIS_AUDIT_NUM_CTX`,
`STASIS_MAX_PENDING_AUDITS`.

Treat that link as sensitive. What is sent to the auditor is the agent's telemetry window, which can
contain secrets from the agent's environment (kernel lines are redacted by pattern, agent logs are
not). Ollama has **no authentication**: put it on a private network, or behind a reverse proxy with
TLS and mutual TLS or a network policy, and do not expose it to the internet. If the server is
unreachable the agent stays frozen and the incident is sealed `inconclusive`: failing to reach the
auditor never resumes anything. `STASIS_NO_AUDIT=1` skips System 2 altogether.

## Licensing a deployment

A license file is optional: a node without one runs in open mode (all features, no agent cap). Set `STASIS_REQUIRE_LICENSE=1` if every node must hold a valid one. Machine-bound licenses use `stasis --machine-id`
(`/etc/machine-id`); use `--any-machine` licenses with an expiry for containers and cloned VM images.
Locations: `/etc/stasis/license.json` (systemd and containers; `STASIS_LICENSE`), or
`~/.config/stasis/license.json` for a user. The agent cap (`--max-agents`) counts live guarded
agents per daemon. Details and the vendor tooling: [licensing.md](licensing.md).

## Operations

| Task | How |
|---|---|
| Stop | `systemctl stop stasisd` / `docker stop` / delete the pod (`SIGTERM`). Agents stay frozen |
| Reopen files / syslog after log rotation | `systemctl reload stasisd` (`SIGHUP`) |
| Resume a frozen agent | `kill -CONT <pid>` after review (its incident is in the vault) |
| List incidents | `ls /var/lib/stasis/vault`; verify `stasis --verify-chain /var/lib/stasis/vault` |
| Read an encrypted incident | `stasis --decrypt <incident> --out <dir>` (asks for the passphrase) |
| Health | `stasis --healthcheck [HOST:PORT]` (exit 0 healthy), `/healthz`, `systemctl status` |
| Upgrade | systemd: unpack the new tarball, `sudo ./install.sh`; Docker: pull and `up -d`; Kubernetes: new image, `rollout` |

Environment variables the daemon reads (flags win): `STASIS_MATCH_CMD`, `STASIS_WATCH_CGROUP`,
`STASIS_EXCLUDE_CMD`, `STASIS_EXPORT`, `STASIS_EXPORT_WEBHOOK_TOKEN`,
`STASIS_EXPORT_WEBHOOK_SECRET`, `STASIS_NODE_NAME`, `STASIS_SCORER`, `STASIS_NO_AUDIT`,
`STASIS_EBPF` / `STASIS_EBPF_OPTIONAL` / `STASIS_EBPF_ENFORCE`, `STASIS_EBPF_LOADER`, `STASIS_EBPF_NO_SUDO`,
`STASIS_REQUIRE_ENCRYPTION`, `STASIS_REQUIRE_LICENSE`, plus the settings in [configuration.md](configuration.md).

## What is verified and what is not

Verified on the development machine (WSL2, kernel 6.18, no root):

- unit tests for discovery, export sinks, capability dropping and the manifests, and the
  end-to-end daemon test (a real process is discovered, a fake kernel helper trips it, it is frozen,
  the incident is sealed and exported, `SIGTERM` stops the daemon);
- the supervisor's capability drop and the helper's, **inside a user namespace** (where a process
  holds all capabilities): `CAP_BPF`/`CAP_PERFMON` are removed from the supervisor and everything
  but those two from the helper's C code;
- `systemd-analyze verify` on the unit;
- the Nuitka standalone build (88 MB, starts, `--help`, license check, finds `bin/stasis-ebpf`);
- the hard eBPF layer loading and enforcing as **root** on the development machine (see [ebpf.md](ebpf.md#the-hard-layer)).

**Not verified**, because it needs a cluster, GitHub or a real service host: the hard layer attaching with only `CAP_BPF` + `CAP_PERFMON` (no root; the tracepoint probes are known to need tracefs access, `fmod_ret` attachment has not been tried under capabilities alone), running the service under systemd with
the file capability and ambient set on a real host; the Docker build and a running container;
the manifests against a live Kubernetes cluster; the GitHub Actions workflows; a standalone build with
Laya bundled; the tracefs behaviour on hosts other than the WSL2 one described above; and
`--watch-cgroup` matching under Kubernetes. Run the checks in [testing.md](testing.md) on a staging
node before relying on it.
