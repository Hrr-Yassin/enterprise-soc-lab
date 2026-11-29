#!/bin/bash
# Enterprise SOC lab response action for Wazuh active response on soc-linux.
# Triggered only through the authenticated manager API after an approval recorded by socctl.
# Arguments (parameters.extra_args): <request-id> <action> <target>
#   contain-ip   <ipv4>   deny SSH logins from one lab source address (rollback: release-ip)
#   release-ip   <ipv4>   remove that containment
#   restore-file <name>   restore an allowlisted monitored file from its baseline copy
#   collect      -        capture volatile evidence (processes, sockets, recent auth log)
#   verify       <what>   report the current state of a previous action
# Every invocation appends one JSON result to /var/log/soc-lab/response.jsonl, which the agent ships.
set -u
LOG=/var/log/soc-lab/response.jsonl
BASELINE=/var/lib/soc-lab/baseline
DROPIN=/etc/ssh/sshd_config.d/90-soc-containment.conf
read -r message
args=$(printf '%s' "$message" | python3 -c 'import json,sys; a=json.load(sys.stdin)["parameters"].get("extra_args",[]); print("\t".join(a))')
IFS=$'\t' read -r request action target <<< "$args"
[[ $request =~ ^[A-Za-z0-9-]{6,40}$ ]] || exit 1
emit() { python3 -c 'import json,sys,datetime; print(json.dumps({"soc_response": {"request": sys.argv[1], "action": sys.argv[2], "target": sys.argv[3], "status": sys.argv[4], "detail": sys.argv[5], "host": "soc-linux", "time": datetime.datetime.now(datetime.timezone.utc).isoformat()}}))' "$request" "$action" "$target" "$1" "$2" >> "$LOG"; }
valid_ip() { python3 -c 'import ipaddress,sys; a=ipaddress.IPv4Address(sys.argv[1]); sys.exit(0 if a.is_loopback and str(a) != "127.0.0.1" else 1)' "$1" 2>/dev/null; }
case "$action" in
  contain-ip)
    # Containment is limited to lab loopback sources so the management path can never be blocked.
    valid_ip "$target" || { emit refused "only lab loopback sources other than 127.0.0.1 may be contained"; exit 0; }
    touch "$DROPIN"
    grep -qx "DenyUsers \*@$target" "$DROPIN" || printf 'DenyUsers *@%s\n' "$target" >> "$DROPIN"
    if sshd -t && systemctl reload ssh; then
      emit applied "sshd denies $(sshd -T 2>/dev/null | grep -ci "^denyusers \*@$target") pattern(s) for $target"
    else
      sed -i "\|^DenyUsers \*@$target\$|d" "$DROPIN"; systemctl reload ssh; emit failed "sshd rejected the containment"
    fi ;;
  release-ip)
    valid_ip "$target" || { emit refused "invalid target"; exit 0; }
    [[ -f $DROPIN ]] && sed -i "\|^DenyUsers \*@$target\$|d" "$DROPIN"
    [[ -s $DROPIN ]] || rm -f "$DROPIN"
    sshd -t && systemctl reload ssh
    emit rolled-back "$(sshd -T 2>/dev/null | grep -ci "^denyusers \*@$target") pattern(s) remain for $target" ;;
  restore-file)
    [[ $target =~ ^(inventory|notes)\.txt$ && -f $BASELINE/$target ]] || { emit refused "file is not allowlisted"; exit 0; }
    install -m 0644 "$BASELINE/$target" "/var/lib/soc-lab/files/$target"
    emit applied "sha256 $(sha256sum "/var/lib/soc-lab/files/$target" | cut -c1-64) matches baseline $(sha256sum "$BASELINE/$target" | cut -c1-64)" ;;
  collect)
    detail=$(python3 - <<'PY'
import json, subprocess
def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
procs = run("ps", "-eo", "pid,ppid,user,etimes,comm", "--sort=-etimes").splitlines()[:40]
sockets = run("ss", "-tunap").splitlines()[:40]
auth = [line for line in open("/var/log/soc-lab/system.log", errors="replace").read().splitlines()[-200:]
        if "sshd" in line or "sudo" in line][-20:]
print(json.dumps({"processes": len(procs) - 1, "process_sample": procs[1:15], "sockets": sockets[1:15],
                  "recent_auth": auth}, separators=(",", ":")))
PY
)
    emit collected "$detail" ;;
  verify)
    case "$target" in
      ip:*) ip=${target#ip:}; emit verified "$(sshd -T 2>/dev/null | grep -ci "^denyusers \*@$ip") deny pattern(s) for $ip" ;;
      file:*) name=${target#file:}; emit verified "sha256 $(sha256sum "/var/lib/soc-lab/files/$name" 2>/dev/null | cut -c1-64) baseline $(sha256sum "$BASELINE/$name" 2>/dev/null | cut -c1-64)" ;;
      *) emit refused "unknown verification target" ;;
    esac ;;
  *) emit refused "action is not allowlisted" ;;
esac
