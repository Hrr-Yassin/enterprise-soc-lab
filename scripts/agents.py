#!/usr/bin/env python3
"""Manage lab agent identities and centrally delivered collection through the private API.

  agents.py groups                 create or update every group in config/agent-groups
  agents.py key NAME --out FILE    issue (or reuse) one agent key into a private file
  agents.py assign NAME GROUP...   place an agent in the given groups
  agents.py list                   show agents, status, version and groups
"""

import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import sys

import health

GROUPS = health.ROOT / "config/agent-groups"
# Files the manager distributes to every agent in a group through its authenticated shared folder.
SHARED = {"windows": [health.ROOT / "endpoints/windows/active-response/soc-exercise.ps1",
                      health.ROOT / "endpoints/windows/active-response/soc-exercise.cmd"]}
NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def agent(name):
    items = [item for item in health.api(f"/agents?name={name}&select=id,name,status,group")["data"]["affected_items"]
             if item["name"] == name]
    if len(items) > 1:
        raise RuntimeError(f"Duplicate endpoint identity {name}")
    return items[0] if items else None


def issue_key(name):
    """Return the client.keys record. Remote enrollment stays disabled on the manager."""
    if not NAME.fullmatch(name):
        raise ValueError("Invalid agent name")
    with (health.STATE / "agent-enrollment.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing = agent(name)
        if existing:
            agent_id = existing["id"]
            key = health.api(f"/agents/{agent_id}/key")["data"]["affected_items"][0]["key"]
        else:
            data = health.api("/agents", method="POST", payload={"name": name, "ip": "any"})["data"]
            agent_id, key = data["id"], data["key"]
    record = base64.b64decode(key, validate=True).decode().strip()
    fields = record.split()
    if len(fields) != 4 or fields[:3] != [agent_id, name, "any"] or not re.fullmatch(r"[a-fA-F0-9]{32,128}", fields[3]):
        raise RuntimeError("Manager returned an unexpected key format")
    return agent_id, record


def sync_groups():
    existing = {item["name"] for item in health.api("/groups?limit=500")["data"]["affected_items"]}
    results = {}
    for path in sorted(GROUPS.glob("*/agent.conf")):
        group = path.parent.name
        if group not in existing:
            try:
                health.api("/groups", method="POST", payload={"group_id": group})
            except RuntimeError:
                # Wazuh 4.14 can report a permission race after it has created the group directory.
                current = {item["name"] for item in health.api("/groups?limit=500")["data"]["affected_items"]}
                if group not in current:
                    raise
        health.api(f"/groups/{group}/configuration", method="PUT", body=path.read_text(),
                   content_type="application/xml", timeout=20)
        for source in SHARED.get(group, []):
            import subprocess
            subprocess.run([health.PODMAN, "exec", "-i", health.MANAGER, "sh", "-c",
                            f"cat > /var/ossec/etc/shared/{group}/.{source.name}.new && "
                            f"chown wazuh:wazuh /var/ossec/etc/shared/{group}/.{source.name}.new && "
                            f"chmod 0660 /var/ossec/etc/shared/{group}/.{source.name}.new && "
                            f"mv -f /var/ossec/etc/shared/{group}/.{source.name}.new /var/ossec/etc/shared/{group}/{source.name}"],
                           # The agent writes shared text files with CRLF, so ship LF to avoid doubled breaks.
                           input=source.read_bytes().replace(b"\r\n", b"\n"), check=True, timeout=60)
        results[group] = "updated"
    return results


def assign(name, groups):
    item = agent(name)
    if not item:
        raise RuntimeError(f"Unknown agent {name}")
    for group in groups:
        health.api(f"/agents/{item['id']}/group/{group}?force_single_group=false", method="PUT")
    return agent(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("groups")
    key = commands.add_parser("key")
    key.add_argument("name")
    key.add_argument("--out", type=Path, required=True)
    placement = commands.add_parser("assign")
    placement.add_argument("name")
    placement.add_argument("groups", nargs="+")
    commands.add_parser("list")
    args = parser.parse_args()
    if args.command == "groups":
        print(json.dumps(sync_groups()))
    elif args.command == "key":
        agent_id, record = issue_key(args.name)
        descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(record + "\n")
        print(f"Issued key for {args.name} (agent {agent_id}) into {args.out}")
    elif args.command == "assign":
        print(json.dumps(assign(args.name, args.groups)))
    else:
        items = health.api("/agents?select=id,name,status,version,group,ip,lastKeepAlive&limit=100")
        print(json.dumps(items["data"]["affected_items"], indent=1))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, KeyError, ValueError) as exc:
        sys.exit(str(exc))
