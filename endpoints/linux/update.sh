#!/usr/bin/env bash
# Apply the current SOC detection prerequisites to the existing soc-linux guest.
# Idempotent and offline: no packages are installed. Run as root inside the guest.
set -euo pipefail
umask 027
[[ $EUID == 0 && $(hostname) == soc-linux ]] || { echo 'Run as root inside soc-linux' >&2; exit 1; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
install -d -m 0750 /var/lib/soc-lab/cron-staging /var/lib/soc-lab/bin
if ! id soc-member >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin --comment 'SOC validation fixture' soc-member
fi
install -o root -g root -m 0640 policy-audit.rules /etc/audit/rules.d/60-enterprise-soc.rules
cat > /etc/rsyslog.d/25-enterprise-soc.conf <<'CONF'
if ($programname == 'sudo' or $programname == 'systemd' or $programname == 'sshd' or
    $programname == 'useradd' or $programname == 'userdel' or $programname == 'usermod' or
    $programname == 'groupadd' or $programname == 'groupdel' or $programname == 'gpasswd' or
    $programname == 'passwd' or $programname == 'chpasswd' or $programname == 'soc-loadgen') then {
  action(type="omfile" file="/var/log/soc-lab/system.log" template="RSYSLOG_TraditionalFileFormat")
}
CONF
rsyslogd -N1 >/dev/null
systemctl restart rsyslog
augenrules --load >/dev/null
install -o root -g wazuh -m 0640 agent.xml /var/ossec/etc/ossec.conf
install -o root -g wazuh -m 0750 soc-response.sh /var/ossec/active-response/bin/soc-response.sh
install -d -m 0750 /var/lib/soc-lab/baseline
for file in inventory notes; do
  [[ -f /var/lib/soc-lab/baseline/$file.txt ]] || printf 'baseline\n' > "/var/lib/soc-lab/baseline/$file.txt"
done
touch /var/log/soc-lab/response.jsonl
systemctl restart wazuh-agent
auditctl -l
