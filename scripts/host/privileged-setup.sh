#!/usr/bin/env bash
# Privileged Fedora host integration for the Enterprise SOC lab. Review before running.
#
#   sudo scripts/host/privileged-setup.sh apply    install or update both host changes
#   sudo scripts/host/privileged-setup.sh status   show the installed state
#   sudo scripts/host/privileged-setup.sh remove   remove both host changes (sensor logs are kept)
#
# It makes exactly two host changes and nothing else:
#  1. One firewalld rich rule in the libvirt zone. It accepts TCP 1514 from the isolated
#     identity-lab subnet to the bridge address only. Agents still need a per-agent key.
#  2. A passive Suricata sensor: a rootful, SELinux-confined Podman container managed by a
#     systemd Quadlet. It sniffs virbr-idlab only, never injects traffic and runs as the lab
#     user after opening the capture socket. Its config is root-owned; rules, logs and the
#     command socket live in the project's private restricted/sensor directory and belong to the
#     lab user, so detection updates and log rotation need no privileges.
set -euo pipefail
umask 022

fail() { printf 'privileged-setup: %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "run with sudo from the lab account"
OWNER_UID=${SUDO_UID:-}
OWNER_GID=${SUDO_GID:-}
[[ $OWNER_UID =~ ^[0-9]+$ && $OWNER_UID -ne 0 && $OWNER_GID =~ ^[0-9]+$ ]] ||
  fail "run through sudo from the unprivileged lab account"

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
BRIDGE=${SOC_LAB_BRIDGE:-virbr-idlab}
SUBNET=${SOC_LAB_SUBNET:-192.0.2.0/24}
COLLECTOR=${SOC_LAB_COLLECTOR:-192.0.2.1}
[[ $BRIDGE =~ ^[a-zA-Z0-9_.-]{1,15}$ && $SUBNET =~ ^[0-9.]{7,15}/[0-9]{1,2}$ && $COLLECTOR =~ ^[0-9.]{7,15}$ ]] ||
  fail "set the bridge interface, IPv4 subnet and collector address for the isolated lab"
AGENT_PORT=1514
ZONE=libvirt
IMAGE=$(<"$ROOT/sensor/image.txt")
[[ $IMAGE =~ ^docker\.io/jasonish/suricata@sha256:[0-9a-f]{64}$ ]] || fail "sensor image must be digest-pinned"
CONFIG_DIR=/etc/enterprise-soc-sensor
STATE_DIR=$ROOT/restricted/sensor
UNIT=enterprise-soc-sensor
QUADLET=/etc/containers/systemd/$UNIT.container
MARKER=$CONFIG_DIR.firewalld-zone-was-default
RENDERED=$ROOT/restricted/sensor/suricata.yaml
RULES=$ROOT/sensor/rules/lab-bridge.rules
RICH_RULE="rule family=\"ipv4\" source address=\"$SUBNET\" destination address=\"$COLLECTOR/32\" port port=\"$AGENT_PORT\" protocol=\"tcp\" accept"

owned_regular_file() {
  [[ -f $1 && ! -L $1 && $(stat -c %u -- "$1") == "$OWNER_UID" ]] || fail "$1 must be a regular file owned by the lab user"
}

firewall_apply() {
  firewall-cmd --state >/dev/null || fail "firewalld is not running"
  firewall-cmd --get-zones | tr ' ' '\n' | grep -qx "$ZONE" || fail "firewalld zone $ZONE is missing"
  if [[ ! -e /etc/firewalld/zones/$ZONE.xml && ! -e $MARKER ]]; then
    : > "$MARKER"
  fi
  firewall-cmd --zone="$ZONE" --query-rich-rule="$RICH_RULE" >/dev/null ||
    firewall-cmd --zone="$ZONE" --add-rich-rule="$RICH_RULE" >/dev/null
  firewall-cmd --permanent --zone="$ZONE" --query-rich-rule="$RICH_RULE" >/dev/null ||
    firewall-cmd --permanent --zone="$ZONE" --add-rich-rule="$RICH_RULE" >/dev/null
}

firewall_remove() {
  if firewall-cmd --zone="$ZONE" --query-rich-rule="$RICH_RULE" >/dev/null; then
    firewall-cmd --zone="$ZONE" --remove-rich-rule="$RICH_RULE" >/dev/null
  fi
  if firewall-cmd --permanent --zone="$ZONE" --query-rich-rule="$RICH_RULE" >/dev/null; then
    firewall-cmd --permanent --zone="$ZONE" --remove-rich-rule="$RICH_RULE" >/dev/null
  fi
  # Drop the /etc copy firewalld wrote only if the zone was package-default before apply.
  if [[ -e $MARKER ]]; then
    firewall-cmd --permanent --zone="$ZONE" --load-zone-defaults >/dev/null
    rm -f -- "$MARKER"
  fi
}

sensor_apply() {
  command -v podman >/dev/null || fail "podman is required"
  [[ -x /usr/lib/systemd/system-generators/podman-system-generator ]] || fail "Podman Quadlet is required"
  owned_regular_file "$RENDERED"
  owned_regular_file "$RULES"
  podman pull -q "$IMAGE" >/dev/null
  [[ -d $STATE_DIR && ! -L $STATE_DIR && $(stat -c %u -- "$STATE_DIR") == "$OWNER_UID" ]] ||
    fail "$STATE_DIR must be a directory owned by the lab user"
  install -d -m 0755 "$CONFIG_DIR"
  install -m 0644 "$RENDERED" "$CONFIG_DIR/suricata.yaml"
  install -d -o "$OWNER_UID" -g "$OWNER_GID" -m 0750 "$STATE_DIR/log" "$STATE_DIR/rules" "$STATE_DIR/run"
  if [[ ! -e $STATE_DIR/rules/lab-bridge.rules ]]; then
    install -o "$OWNER_UID" -g "$OWNER_GID" -m 0640 "$RULES" "$STATE_DIR/rules/lab-bridge.rules"
  fi
  # Validate the exact config and rules before the unit uses them.
  podman run --rm --network none --label io.enterprise-soc-lab.owner=enterprise-soc-lab \
    -v "$CONFIG_DIR:/etc/soc-sensor:ro,z" -v "$STATE_DIR/rules:/var/lib/soc-sensor/rules:ro,z" \
    --entrypoint sh "$IMAGE" -c 'cp -a /etc/suricata.dist/. /etc/suricata/ &&
      suricata -T -c /etc/soc-sensor/suricata.yaml -l /tmp >/tmp/test.log 2>&1 || { cat /tmp/test.log; exit 1; }'
  install -d -m 0755 /etc/containers/systemd
  cat > "$QUADLET.pending" <<EOF
# Managed by enterprise-soc-lab scripts/host/privileged-setup.sh
[Unit]
Description=Enterprise SOC passive Suricata sensor on $BRIDGE
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=$UNIT
Image=$IMAGE
Label=io.enterprise-soc-lab.owner=enterprise-soc-lab
Network=host
AddCapability=NET_ADMIN NET_RAW SYS_NICE
Environment=PUID=$OWNER_UID PGID=$OWNER_GID
Tmpfs=/etc/suricata
Tmpfs=/var/lib/suricata
Volume=$CONFIG_DIR:/etc/soc-sensor:ro,z
Volume=$STATE_DIR/rules:/var/lib/soc-sensor/rules:ro,z
Volume=$STATE_DIR/log:/var/log/suricata:z
Volume=$STATE_DIR/run:/var/run/suricata:z
PodmanArgs=--memory=768m --cpus=1 --pids-limit=256
Exec=-c /etc/soc-sensor/suricata.yaml --af-packet=$BRIDGE

[Service]
# The bridge exists only while the identity-lab network is active. Retry until it appears.
Restart=always
RestartSec=30
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
EOF
  mv -f -- "$QUADLET.pending" "$QUADLET"
  systemctl daemon-reload
  systemctl restart "$UNIT.service"
}

sensor_remove() {
  if [[ -e $QUADLET ]]; then
    systemctl stop "$UNIT.service" 2>/dev/null || true
    rm -f -- "$QUADLET"
    systemctl daemon-reload
  fi
  rm -rf -- "$CONFIG_DIR"
}

status() {
  printf 'firewall runtime:   %s\n' "$(firewall-cmd --zone="$ZONE" --query-rich-rule="$RICH_RULE" 2>/dev/null || true)"
  printf 'firewall permanent: %s\n' "$(firewall-cmd --permanent --zone="$ZONE" --query-rich-rule="$RICH_RULE" 2>/dev/null || true)"
  printf 'sensor unit:        %s\n' "$(systemctl is-active "$UNIT.service" 2>/dev/null || true)"
  printf 'bridge present:     %s\n' "$([[ -d /sys/class/net/$BRIDGE ]] && echo yes || echo no)"
  podman ps --filter "name=^$UNIT\$" --format 'container:          {{.Names}} {{.Status}}' 2>/dev/null || true
}

case "${1:-}" in
  apply) firewall_apply; sensor_apply; status ;;
  status) status ;;
  remove) sensor_remove; firewall_remove; status ;;
  *) fail "usage: sudo $0 {apply|status|remove}" ;;
esac
