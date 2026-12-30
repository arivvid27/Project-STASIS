#!/usr/bin/env bash
# Install Stasis from an unpacked release tarball (run it from inside the unpacked directory, as root).
#
#   sudo ./install.sh                       # /opt/stasis, system user "stasis", systemd unit (not started)
#   sudo ./install.sh --enable --start      # ... and start guarding now
#   sudo ./install.sh --prefix /srv/stasis --user svc-stasis --no-service
#
# Layout: /opt/stasis/{stasis,bin/stasis-ebpf,bin/stasis.bpf.o,...} owned by root;
#         /usr/local/bin/stasis -> /opt/stasis/stasis; /etc/stasis (config, license);
#         /var/lib/stasis (vault + state, owned by the service user).
# Safe to run again to upgrade: configuration, license and the vault are never overwritten.
set -euo pipefail

PREFIX=/opt/stasis
SVC_USER=stasis
INSTALL_SERVICE=1
ENABLE=0
START=0
TRACEFS=auto   # auto | dac | none

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift ;;
        --user) SVC_USER="$2"; shift ;;
        --no-service) INSTALL_SERVICE=0 ;;
        --enable) ENABLE=1 ;;
        --start) START=1 ;;
        --tracefs) TRACEFS="$2"; shift ;;
        -h|--help) usage 0 ;;
        *) echo "unknown option $1" >&2; usage 2 ;;
    esac
    shift
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh)"
[ "$(uname -s)" = Linux ] || die "Linux only"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -x "$SRC/stasis" ] && [ -f "$SRC/bin/stasis-ebpf" ] && [ -f "$SRC/bin/stasis.bpf.o" ] \
    || die "run this from the unpacked release directory (stasis, bin/stasis-ebpf and bin/stasis.bpf.o must be next to it)"
SHARE="$SRC/share/deploy/systemd"
[ -d "$SHARE" ] || SHARE="$SRC"   # running from a git checkout's deploy/systemd

command -v setcap >/dev/null || die "setcap not found (apt install libcap2-bin / dnf install libcap)"
[ "$(uname -r | cut -d. -f1)" -ge 5 ] || die "kernel $(uname -r) is too old (5.8+ needed for CAP_BPF)"

say "Service user"
if ! getent group "$SVC_USER" >/dev/null; then groupadd --system "$SVC_USER"; fi
if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SVC_USER" --home-dir /var/lib/stasis --no-create-home \
        --shell /usr/sbin/nologin --comment "Stasis agent containment" "$SVC_USER"
fi

say "Installing to $PREFIX"
NEW="${PREFIX}.new.$$"
rm -rf "$NEW"
mkdir -p "$NEW"
cp -a "$SRC/." "$NEW/"
rm -f "$NEW/install.sh" "$NEW/uninstall.sh"
cp "$SRC/install.sh" "$SRC/uninstall.sh" "$NEW/share/" 2>/dev/null || true
chown -R root:root "$NEW"
chmod -R go-w "$NEW"
# The helper is the only file carrying privilege: root-owned, runnable by the service group only, so an
# ordinary local user cannot use it to load BPF programs.
chown root:"$SVC_USER" "$NEW/bin/stasis-ebpf"
chmod 0750 "$NEW/bin/stasis-ebpf"
setcap cap_bpf,cap_perfmon+ep "$NEW/bin/stasis-ebpf" || die "setcap failed (does $(dirname "$PREFIX") support extended attributes, and is it not mounted nosuid?)"
if [ -e "$PREFIX" ]; then rm -rf "${PREFIX}.prev"; mv "$PREFIX" "${PREFIX}.prev"; fi
mv "$NEW" "$PREFIX"
ln -sfn "$PREFIX/stasis" /usr/local/bin/stasis
getcap "$PREFIX/bin/stasis-ebpf"
if grep -qw nosuid < <(findmnt -T "$PREFIX" -no OPTIONS); then
    warn "$PREFIX is on a nosuid mount: the kernel ignores file capabilities there. The systemd unit still works (it grants the capabilities itself), but running the helper directly will not."
fi

say "Configuration and state"
install -d -o root -g "$SVC_USER" -m 0750 /etc/stasis /etc/stasis/policies
[ -e /etc/stasis/stasis.env ] || install -o root -g "$SVC_USER" -m 0640 "$SHARE/stasis.env" /etc/stasis/stasis.env
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0700 /var/lib/stasis /var/lib/stasis/vault /var/lib/stasis/state
[ -e /etc/stasis/license.json ] || echo "note: no license file; running in open mode (all features). To use one: /etc/stasis/license.json (stasis --license-info checks it)"

if [ "$INSTALL_SERVICE" = 1 ]; then
    say "systemd unit"
    command -v systemctl >/dev/null || die "systemctl not found (use --no-service)"
    sed "s#/opt/stasis#${PREFIX}#g; s#^User=stasis#User=${SVC_USER}#; s#^Group=stasis#Group=${SVC_USER}#" \
        "$SHARE/stasisd.service" > /etc/systemd/system/stasisd.service
    chmod 0644 /etc/systemd/system/stasisd.service

    mode="$(stat -c %a /sys/kernel/tracing 2>/dev/null || echo missing)"
    if [ "$mode" = missing ]; then
        warn "tracefs is not mounted at /sys/kernel/tracing; mount it (mount -t tracefs nodev /sys/kernel/tracing) or kernel telemetry will not start"
    elif [ "$TRACEFS" != none ] && [ $(( 0$mode & 05 )) -eq 0 ]; then
        # tracefs is root-only here, and the kernel probes are attached through it.
        say "tracefs is mode $mode: allowing the service CAP_DAC_READ_SEARCH (the helper drops it after attaching)"
        install -d /etc/systemd/system/stasisd.service.d
        cat > /etc/systemd/system/stasisd.service.d/10-tracefs.conf <<'DROPIN'
# tracefs (/sys/kernel/tracing) is readable by root only on this host. Reading it needs this one
# extra capability; stasis-ebpf gives it up as soon as its probes are attached.
# Remove this file if you instead make tracefs group-readable:  mount -o remount,gid=stasis,mode=0750 /sys/kernel/tracing
[Service]
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH
DROPIN
    fi
    systemctl daemon-reload
    [ "$ENABLE" = 1 ] && systemctl enable stasisd.service
    if [ "$START" = 1 ]; then systemctl restart stasisd.service; fi
fi

say "Installed $(cat "$PREFIX/VERSION" 2>/dev/null || echo stasis)"
cat <<NEXT

Next steps
  1. License (optional, open mode runs without): cp your-license.json /etc/stasis/license.json && chgrp $SVC_USER /etc/stasis/license.json && chmod 0640 /etc/stasis/license.json
                stasis --machine-id        # the id to send for a machine-bound license
  2. Configure: edit /etc/stasis/stasis.env (STASIS_MATCH_CMD: which processes to guard)
  3. Vault:     sudo -u $SVC_USER env STASIS_VAULT_DIR=/var/lib/stasis/vault stasis --init-vault   # optional, encrypts incidents
  4. Run:       systemctl enable --now stasisd && journalctl -u stasisd -f
  5. Check:     systemctl show stasisd -p MainPID | cut -d= -f2 | xargs -I{} grep -E 'Cap(Eff|Prm)' /proc/{}/status
Docs: $PREFIX/share/docs/deployment.md
NEXT
