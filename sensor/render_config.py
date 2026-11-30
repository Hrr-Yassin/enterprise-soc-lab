#!/usr/bin/env python3
"""Render the passive bridge sensor configuration from the pinned Suricata default config.

The sensor only listens on the isolated identity-lab bridge. Its EVE output is
restricted to the event types the SOC indexes, rule-based Lua is disabled and
the command socket lives in the sensor's private runtime directory.
"""

import argparse
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml

BRIDGE = "virbr-idlab"
EVE_TYPES = [
    {"alert": {"metadata": True, "tagged-packets": False}},
    {"anomaly": {"enabled": True, "types": {"decode": False, "stream": False, "applayer": True}}},
    {"http": {"extended": True}},
    # Wazuh 4.14 rule fields cannot reach into the DNS v3 queries array, so keep the flat v2 layout.
    {"dns": {"version": 2, "requests": True, "responses": True}},
    {"tls": {"extended": True}},
    "smb",
    "krb5",
    "ldap",
    {"stats": {"totals": True, "threads": False, "deltas": True}},
    "flow",
]


def render(source, interface=BRIDGE, *, subnet="192.0.2.0/24", collector="192.0.2.1", dc="192.0.2.10"):
    network = IPv4Network(subnet)
    admin, resolver = IPv4Address(collector), IPv4Address(dc)
    if admin == resolver or admin not in network or resolver not in network:
        raise ValueError("Use distinct collector and DC IPv4 addresses on the isolated subnet")
    config = yaml.safe_load(source)
    groups = config["vars"]["address-groups"]
    for name in list(groups):
        if name not in {"EXTERNAL_NET", "AIM_SERVERS"}:
            groups[name] = "$HOME_NET"
    groups.update({
        "HOME_NET": f"[{network}]",
        "EXTERNAL_NET": "!$HOME_NET",
        "LAB_ADMIN": str(admin),
        "LAB_DC": str(resolver),
        "LAB_DNS": str(resolver),
        "LAB_CLIENTS": f"[{network},!{admin},!{resolver}]",
    })
    config["default-log-dir"] = "/var/log/suricata/"
    config["stats"] = {"enabled": True, "interval": 300}
    config["outputs"] = [{"eve-log": {
        "enabled": True, "filetype": "regular", "filename": "eve.json", "community-id": True,
        "types": EVE_TYPES,
    }}]
    config["logging"]["outputs"] = [
        {"console": {"enabled": True}},
        {"file": {"enabled": True, "level": "info", "filename": "suricata.log"}},
    ]
    capture = {"cluster-id": 98, "cluster-type": "cluster_flow", "defrag": True,
               "tpacket-v3": True, "checksum-checks": "no", "threads": 1}
    config["af-packet"] = [{"interface": interface, **capture}, {"interface": "default", **capture}]
    config["pcap"] = [{"interface": "default", "checksum-checks": "no"}]
    config["host-mode"] = "sniffer-only"
    config["stream"]["checksum-validation"] = False
    config["unix-command"] = {"enabled": True, "filename": "/var/run/suricata/suricata-command.socket"}
    security = config.setdefault("security", {})
    security["limit-noproc"] = True
    security["lua"] = {**(security.get("lua") or {}), "allow-rules": False}
    config["default-rule-path"] = "/var/lib/soc-sensor/rules"
    config["rule-files"] = ["lab-bridge.rules"]
    # Bound memory for a two-guest lab segment.
    config["flow"]["memcap"] = "32mb"
    config["defrag"]["memcap"] = "16mb"
    config["host"]["memcap"] = "16mb"
    config["stream"]["memcap"] = "64mb"
    config["stream"]["reassembly"]["memcap"] = "128mb"
    return yaml.safe_dump(config, version=(1, 1), explicit_start=True, sort_keys=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="suricata.yaml shipped in the pinned image")
    parser.add_argument("output", type=Path)
    parser.add_argument("--interface", default=BRIDGE)
    parser.add_argument("--subnet", default="192.0.2.0/24")
    parser.add_argument("--collector", default="192.0.2.1")
    parser.add_argument("--dc", default="192.0.2.10")
    args = parser.parse_args()
    rendered = render(args.source.read_text(), args.interface, subnet=args.subnet, collector=args.collector, dc=args.dc)
    staging = args.output.with_suffix(".pending")
    staging.write_text(rendered)
    staging.chmod(0o644)
    staging.replace(args.output)


if __name__ == "__main__":
    main()
