#!/usr/bin/env python3
"""Render, test and apply the manager ossec.conf from the pinned template plus the project overlay.

  manager_config.py diff     show the change against the deployed configuration
  manager_config.py apply    test the candidate with each daemon's -t check, then restart the manager

The previous configuration is restored automatically if the manager fails to become ready.
"""

import argparse
import difflib
from pathlib import Path
import re
import subprocess
import sys
import time

import health
import init_stack

ROOT = health.ROOT
DEPLOYED = health.STATE / "manager/etc/ossec.conf"
LISTS = health.STATE / "manager/etc/lists"
OVERLAY = ROOT / "config/manager/ossec-overlay.xml"
# wazuh-integratord has no working -t mode in 4.14; its startup is checked in ossec.log instead.
DAEMONS = ("wazuh-analysisd", "wazuh-logcollector", "wazuh-remoted")


def render():
    base = init_stack.manager_config(init_stack.SOURCE / "wazuh_cluster/wazuh_manager.conf")
    overlay = OVERLAY.read_text()
    lists = sorted(path.name for path in LISTS.glob("soc-*") if path.suffix != ".json") if LISTS.is_dir() else []
    # A second <ruleset> block replaces the main block's lists and silently disables every rule that
    # depends on a stock list. Add the lab lists to the main block instead.
    anchor = "    <list>etc/lists/malicious-ioc/malware-hashes</list>\n"
    if base.count(anchor) != 1:
        raise RuntimeError("The pinned manager template no longer has the expected ruleset anchor")
    block = "".join(f"    <list>etc/lists/{name}</list>\n" for name in lists)
    base = base.replace(anchor, anchor + block)
    overlay = overlay.replace("  <!-- @LISTS@ -->\n", "")
    return base.rstrip("\n") + "\n\n" + overlay


def test(candidate):
    subprocess.run([health.PODMAN, "exec", "-i", health.MANAGER, "sh", "-c",
                    "cat > /tmp/soc-candidate.conf && chown root:wazuh /tmp/soc-candidate.conf && "
                    "chmod 0640 /tmp/soc-candidate.conf"], input=candidate, text=True, check=True, timeout=30)
    try:
        # integratord exits non-zero when no integration is configured, so test it only when one is.
        for daemon in [name for name in DAEMONS if name != "wazuh-integratord" or "<integration>" in candidate]:
            result = subprocess.run([health.PODMAN, "exec", health.MANAGER, f"/var/ossec/bin/{daemon}", "-t",
                                     "-c", "/tmp/soc-candidate.conf"], capture_output=True, text=True, timeout=120)
            if result.returncode:
                raise RuntimeError(f"{daemon} rejected the candidate: {(result.stderr or result.stdout)[-800:]}")
    finally:
        subprocess.run([health.PODMAN, "exec", health.MANAGER, "rm", "-f", "/tmp/soc-candidate.conf"], timeout=30)


def enabled_rules():
    """Rule count from the most recent analysisd start, the ruleset integrity signal."""
    result = subprocess.run([health.PODMAN, "exec", health.MANAGER, "grep", "-h", "Total rules enabled",
                             "/var/ossec/logs/ossec.log"], capture_output=True, text=True, timeout=30)
    counts = re.findall(r"Total rules enabled: '(\d+)'", result.stdout)
    return int(counts[-1]) if counts else None, len(counts)


def ready(seconds):
    expires = time.monotonic() + seconds
    while time.monotonic() < expires:
        try:
            health.checks()
            return True
        except Exception:  # noqa: BLE001 - keep polling until the deadline
            time.sleep(5)
    return False


def sync_integrations():
    """Stage tracked integrations where the manager entrypoint installs them on start."""
    target = health.STATE / "manager/integrations"
    target.mkdir(mode=0o700, exist_ok=True)
    for source in sorted((ROOT / "config/manager/integrations").glob("custom-soc-*")):
        (target / source.name).write_bytes(source.read_bytes())
        (target / source.name).chmod(0o700)


def apply():
    sync_integrations()
    candidate = render()
    previous = DEPLOYED.read_text()
    if candidate == previous:
        print("Deployed configuration already matches the template and overlay")
        return 0
    test(candidate)
    baseline, starts = enabled_rules()
    backup = DEPLOYED.with_suffix(".conf.prev")
    backup.write_text(previous)
    backup.chmod(0o600)
    staging = DEPLOYED.with_suffix(".conf.pending")
    staging.write_text(candidate)
    staging.chmod(0o600)
    staging.replace(DEPLOYED)
    subprocess.run([health.PODMAN, "restart", health.MANAGER], check=True, capture_output=True, timeout=180)
    if ready(240):
        count, now_starts = enabled_rules()
        if count is not None and now_starts > starts and (baseline is None or count >= baseline):
            print(f"Applied the rendered manager configuration ({count} rules enabled, previously {baseline})")
            return 0
        print(f"Ruleset integrity check failed: {count} rules enabled after restart, {baseline} before",
              file=sys.stderr)
    backup.replace(DEPLOYED)
    subprocess.run([health.PODMAN, "restart", health.MANAGER], check=True, capture_output=True, timeout=180)
    raise RuntimeError("Manager did not become ready. The previous configuration was restored.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("diff", "apply"))
    args = parser.parse_args()
    if args.command == "diff":
        diff = difflib.unified_diff(DEPLOYED.read_text().splitlines(), render().splitlines(),
                                    "deployed", "rendered", lineterm="")
        print("\n".join(diff) or "No change")
        return 0
    return apply()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
