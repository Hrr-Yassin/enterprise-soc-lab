#!/usr/bin/env bash
# Scheduled SOC jobs as systemd user timers. Usage: scripts/timers.sh {install|status|uninstall}
# Without lingering, user timers run while the lab owner is logged in (loginctl enable-linger to keep them running).
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
PY=${SOC_PYTHON:-$(cd -- "$ROOT/.." && pwd)/.venv/bin/python}
UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
declare -A JOBS=(
  [soc-monitor]="$PY -B $ROOT/scripts/soc_monitor.py run|*:0/2"
  [soc-triage]="$PY -B $ROOT/scripts/socctl.py triage|*:1/2"
  [soc-ti-update]="$PY -B $ROOT/scripts/ti.py update|00/6:15"
  [soc-backup]="/bin/sh -c '$PY -B $ROOT/scripts/backup.py create && $PY -B $ROOT/scripts/backup.py retention'|*-*-* 02:30"
)
case "${1:-}" in
  install)
    mkdir -p "$UNITS"
    for name in "${!JOBS[@]}"; do
      IFS='|' read -r command schedule <<< "${JOBS[$name]}"
      printf '[Unit]\nDescription=Enterprise SOC %s\n\n[Service]\nType=oneshot\nWorkingDirectory=%s/scripts\nExecStart=%s\nNice=5\n' \
        "$name" "$ROOT" "$command" > "$UNITS/$name.service"
      printf '[Unit]\nDescription=Enterprise SOC %s schedule\n\n[Timer]\nOnCalendar=%s\nPersistent=true\nRandomizedDelaySec=15\n\n[Install]\nWantedBy=timers.target\n' \
        "$name" "$schedule" > "$UNITS/$name.timer"
    done
    systemctl --user daemon-reload
    for name in "${!JOBS[@]}"; do systemctl --user enable --now "$name.timer" >/dev/null; done
    systemctl --user list-timers 'soc-*' --no-pager ;;
  status) systemctl --user list-timers 'soc-*' --no-pager ;;
  uninstall)
    for name in "${!JOBS[@]}"; do
      systemctl --user disable --now "$name.timer" >/dev/null 2>&1 || true
      rm -f -- "$UNITS/$name.service" "$UNITS/$name.timer"
    done
    systemctl --user daemon-reload ;;
  *) echo "Usage: $0 {install|status|uninstall}" >&2; exit 2 ;;
esac
