#!/usr/bin/env bash
# Rootless relay from the identity-lab bridge address to the manager's loopback agent listener.
#   scripts/agent_relay.sh {install|start|stop|status|uninstall}
# The relay forwards the encrypted Wazuh agent channel only. The manager keeps remote
# enrollment disabled, so a guest still needs a key issued through the private API.
set -euo pipefail
umask 077
COLLECTOR=${SOC_LAB_COLLECTOR:-192.0.2.1}
LISTEN="$COLLECTOR:1514"
TARGET=127.0.0.1:15140
NAME=enterprise-soc-agent-relay
UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
PROXY=/usr/lib/systemd/systemd-socket-proxyd

fail() { printf '%s\n' "$*" >&2; exit 1; }

install_units() {
  [[ $COLLECTOR =~ ^[0-9.]{7,15}$ ]] || fail "SOC_LAB_COLLECTOR must be an IPv4 address"
  [[ -x $PROXY ]] || fail "systemd-socket-proxyd is required"
  mkdir -p -- "$UNITS"
  cat > "$UNITS/$NAME.socket" <<EOF
# Managed by enterprise-soc-lab scripts/agent_relay.sh
[Unit]
Description=Enterprise SOC Wazuh agent relay on the identity-lab bridge

[Socket]
ListenStream=$LISTEN
# Bind before libvirt creates the bridge address.
FreeBind=true
NoDelay=true
Backlog=32

[Install]
WantedBy=sockets.target
EOF
  cat > "$UNITS/$NAME.service" <<EOF
# Managed by enterprise-soc-lab scripts/agent_relay.sh
[Unit]
Description=Enterprise SOC Wazuh agent relay to the loopback manager listener
Requires=$NAME.socket
After=$NAME.socket

[Service]
ExecStart=$PROXY --connections-max=16 $TARGET
NoNewPrivileges=true
PrivateTmp=true
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now "$NAME.socket" >/dev/null
}

case "${1:-}" in
  install) install_units; systemctl --user is-active "$NAME.socket" ;;
  start) systemctl --user start "$NAME.socket" ;;
  stop) systemctl --user stop "$NAME.socket" "$NAME.service" ;;
  status)
    printf 'socket:  %s\n' "$(systemctl --user is-active "$NAME.socket" || true)"
    printf 'service: %s\n' "$(systemctl --user is-active "$NAME.service" || true)"
    ss -Htln "sport = :${LISTEN##*:}" | awk '{print "listen:  " $4}' ;;
  uninstall)
    systemctl --user disable --now "$NAME.socket" >/dev/null 2>&1 || true
    systemctl --user stop "$NAME.service" >/dev/null 2>&1 || true
    rm -f -- "$UNITS/$NAME.socket" "$UNITS/$NAME.service"
    systemctl --user daemon-reload ;;
  *) fail "Usage: $0 {install|start|stop|status|uninstall}" ;;
esac
