#!/usr/bin/env bash
# Remove Stasis. Keeps /etc/stasis and the vault (your evidence) unless --purge is given.
#   sudo ./uninstall.sh [--prefix /opt/stasis] [--user stasis] [--purge]
set -euo pipefail
PREFIX=/opt/stasis; SVC_USER=stasis; PURGE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift ;;
        --user) SVC_USER="$2"; shift ;;
        --purge) PURGE=1 ;;
        *) echo "usage: $0 [--prefix DIR] [--user NAME] [--purge]" >&2; exit 2 ;;
    esac
    shift
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
if command -v systemctl >/dev/null; then
    systemctl disable --now stasisd.service 2>/dev/null || true
    rm -rf /etc/systemd/system/stasisd.service /etc/systemd/system/stasisd.service.d
    systemctl daemon-reload
fi
echo "Note: agents frozen by Stasis stay frozen (SIGSTOP). Resume one with: kill -CONT <pid>"
rm -f /usr/local/bin/stasis
rm -rf "$PREFIX" "${PREFIX}.prev"
if [ "$PURGE" = 1 ]; then
    rm -rf /etc/stasis /var/lib/stasis
    id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" || true
    getent group "$SVC_USER" >/dev/null && groupdel "$SVC_USER" || true
else
    echo "Kept /etc/stasis and /var/lib/stasis (the quarantine vault). Use --purge to delete them."
fi
