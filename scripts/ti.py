#!/usr/bin/env python3
"""Threat intelligence pipeline for the Enterprise SOC lab.

  ti.py update [--offline]                 fetch, normalize, deduplicate, score, expire, publish
  ti.py watch TYPE VALUE --ttl SECONDS --reason TEXT   add a short-lived lab-validation indicator
  ti.py status                             show active, expired and per-source counts

Lookups are local: indicators are compiled into Wazuh CDB lists and an enrichment index on the
manager. Nothing about lab telemetry is sent to an intelligence provider. Only TLP:CLEAR/WHITE
MISP events are ingested, and public feeds may not introduce private or reserved addresses.
"""

import argparse
from datetime import datetime, timedelta, timezone
import email.utils
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request

import health

ROOT = health.ROOT
CONFIG = json.loads((ROOT / "config/ti/sources.json").read_text())
STATE = ROOT / "restricted/ti"
CACHE = STATE / "cache"
LAB = STATE / "lab-watchlist.json"
INDEX = STATE / "indicators.json"
LISTS = health.STATE / "manager/etc/lists"
EVENTS = ROOT / "restricted/host-events/ti.jsonl"
DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
USER_AGENT = "soc-lab-ti/1.0"


def now():
    return datetime.now(timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_time(value, default):
    if not value:
        return default
    value = str(value).strip()
    if value.isdigit():
        return datetime.fromtimestamp(int(value), timezone.utc)
    for candidate in (value.replace("Z", "+00:00"), value.replace(" ", "T") + "+00:00", value + "T00:00:00+00:00"):
        try:
            parsed = datetime.fromisoformat(candidate)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return default


def fetch(source, offline):
    """Conditional GET with a local cache. The cache is the offline fallback."""
    folder = CACHE / source["name"]
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / "payload"
    meta_path = folder / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    if offline:
        return target.read_bytes() if target.exists() else None, {"status": "cache", **meta}
    request = urllib.request.Request(source["url"], headers={"User-Agent": USER_AGENT})
    if meta.get("etag") and target.exists():
        request.add_header("If-None-Match", meta["etag"])
    if meta.get("last_modified") and target.exists():
        request.add_header("If-Modified-Since", meta["last_modified"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=60) as response:
            body = response.read(30_000_000)
            meta = {"etag": response.headers.get("ETag"), "last_modified": response.headers.get("Last-Modified"),
                    "fetched": iso(now()), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
            target.write_bytes(body)
            meta_path.write_text(json.dumps(meta))
            return body, {"status": "fetched", **meta}
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and target.exists():
            return target.read_bytes(), {"status": "not-modified", **meta}
        if target.exists():
            return target.read_bytes(), {"status": f"http-{exc.code}-cache", **meta}
        return None, {"status": f"http-{exc.code}"}
    except OSError as exc:
        return (target.read_bytes() if target.exists() else None), {"status": f"error-cache:{type(exc).__name__}", **meta}


def misp_events(source, offline):
    """Fetch the most recently updated MISP feed events, keeping only allowed TLP."""
    manifest_source = {**source, "name": source["name"] + "-manifest", "url": source["url"] + "manifest.json"}
    body, status = fetch(manifest_source, offline)
    if not body:
        return [], status
    manifest = json.loads(body)
    recent = sorted(manifest.items(), key=lambda item: int(item[1].get("timestamp", 0)), reverse=True)
    events, skipped = [], 0
    for uuid, meta in recent:
        if len(events) >= source.get("max_events", 5):
            break
        tags = {tag["name"].lower() for tag in meta.get("Tag", [])}
        if not tags & set(source["allowed_tlp"]) or any(t.startswith("tlp:") and t not in source["allowed_tlp"] for t in tags):
            skipped += 1
            continue
        event_body, _ = fetch({**source, "name": f"{source['name']}-{uuid}", "url": source["url"] + f"{uuid}.json"}, offline)
        if event_body:
            events.append(json.loads(event_body)["Event"])
    return events, {**status, "events": len(events), "tlp_skipped": skipped}


def parse(source, offline):
    fetched_at = now()
    if source["format"] == "misp-feed":
        events, status = misp_events(source, offline)
        raw = []
        for event in events:
            attributes = list(event.get("Attribute", []))
            for item in event.get("Object", []):
                attributes += item.get("Attribute", [])
            when = parse_time(event.get("timestamp"), fetched_at)
            for attribute in attributes:
                tags = {tag["name"].lower() for tag in attribute.get("Tag", [])}
                if any(t.startswith("tlp:") and t not in source["allowed_tlp"] for t in tags):
                    continue
                kind = {"ip-dst": "ipv4", "ip-src": "ipv4", "domain": "domain", "hostname": "domain",
                        "url": "url", "sha256": "sha256"}.get(attribute["type"])
                if kind and attribute.get("to_ids", True):
                    raw.append({"type": kind, "value": attribute["value"],
                                "seen": parse_time(attribute.get("timestamp"), when),
                                "context": event.get("info", "")[:120]})
        return raw, status
    body, status = fetch(source, offline)
    if not body:
        return [], status
    if source["format"] == "feodo-json":
        return [{"type": "ipv4", "value": item["ip_address"],
                 "seen": parse_time(item.get("last_online") or item.get("first_seen"), fetched_at),
                 "context": f'{item.get("malware", "botnet C2")} port {item.get("port")}'}
                for item in json.loads(body)], status
    if source["format"] == "lines-ipv4":
        seen = parse_time(email.utils.parsedate_to_datetime(status["last_modified"]).isoformat()
                          if status.get("last_modified") else None, fetched_at)
        return [{"type": "ipv4", "value": line.strip(), "seen": seen, "context": "compromised host"}
                for line in body.decode(errors="replace").splitlines() if line.strip() and not line.startswith("#")], status
    raise ValueError(f"Unknown feed format {source['format']}")


def normalize(kind, value, lab):
    value = value.strip()
    if kind == "ipv4":
        try:
            address = ipaddress.IPv4Address(value.split(":")[0])
        except ValueError:
            return None
        # Public feeds must not inject private, loopback or reserved space into lab matching.
        return str(address) if lab or address.is_global else None
    if kind == "domain":
        try:
            value = value.rstrip(".").lower().encode("idna").decode()
        except UnicodeError:
            return None
        return value if DOMAIN.match(value) else None
    if kind == "url":
        parts = urllib.parse.urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))
    if kind == "sha256":
        value = value.lower()
        return value if SHA256.match(value) else None
    return None


def score(sources, seen, kind, moment):
    """Best source prior, decayed by age with a per-type half-life, plus corroboration."""
    base = max(entry["reliability"] for entry in sources)
    age = max(0.0, (moment - seen).total_seconds() / 86400)
    decayed = base * math.pow(0.5, age / CONFIG["half_life_days"][kind])
    return min(100, round(decayed + 10 * (len({entry["source"] for entry in sources}) - 1)))


def build(offline=False):
    moment = now()
    merged, stats = {}, {}
    for source in CONFIG["sources"]:
        raw, status = parse(source, offline)
        accepted = 0
        for item in raw:
            value = normalize(item["type"], item["value"], lab=False)
            if not value:
                continue
            accepted += 1
            entry = merged.setdefault((item["type"], value), {"type": item["type"], "value": value, "sources": [],
                                                            "first_seen": item["seen"], "last_seen": item["seen"]})
            entry["first_seen"] = min(entry["first_seen"], item["seen"])
            entry["last_seen"] = max(entry["last_seen"], item["seen"])
            if source["name"] not in {s["source"] for s in entry["sources"]}:
                entry["sources"].append({"source": source["name"], "reliability": source["reliability"],
                                         "context": item["context"]})
        stats[source["name"]] = {"status": status.get("status"), "parsed": len(raw), "accepted": accepted,
                                 **{key: status[key] for key in ("events", "tlp_skipped", "fetched") if key in status}}
    lab = json.loads(LAB.read_text()) if LAB.exists() else []
    for item in lab:
        value = normalize(item["type"], item["value"], lab=True)
        if value:
            merged[(item["type"], value)] = {
                "type": item["type"], "value": value, "first_seen": parse_time(item["added"], moment),
                "last_seen": parse_time(item["added"], moment), "expires_override": parse_time(item["expires"], moment),
                "sources": [{"source": "lab-validation", "reliability": 100, "context": item["reason"]}]}
    indicators, expired = [], 0
    for entry in merged.values():
        kind = entry["type"]
        expires = entry.pop("expires_override", None) or entry["last_seen"] + timedelta(days=CONFIG["ttl_days"][kind])
        active = expires > moment
        expired += not active
        indicators.append({**entry, "first_seen": iso(entry["first_seen"]), "last_seen": iso(entry["last_seen"]),
                           "expires": iso(expires), "active": active,
                           "confidence": score(entry["sources"], entry["last_seen"], kind, moment) if active else 0})
    return indicators, stats, expired


def cdb_key(indicator):
    keys = [indicator["value"]]
    if indicator["type"] == "sha256":
        keys.append("SHA256=" + indicator["value"].upper())  # Sysmon Hashes field form
    return keys


def publish(indicators, stats, expired):
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    LISTS.mkdir(parents=True, exist_ok=True, mode=0o700)
    active = [item for item in indicators if item["active"]]
    for kind, name in (("ipv4", "soc-ti-ipv4"), ("domain", "soc-ti-domain"), ("sha256", "soc-ti-sha256")):
        lines = []
        for item in sorted((i for i in active if i["type"] == kind), key=lambda i: i["value"]):
            sources = "+".join(source["source"] for source in item["sources"])
            for key in cdb_key(item):
                lines.append(f'"{key}":{item["confidence"]}|{sources}|{item["expires"][:10]}')
        # A list must not be empty or analysisd refuses it. The sentinel can never match telemetry.
        lines = lines or [f'"soc-ti-empty.invalid":0|sentinel|{iso(now())[:10]}']
        (LISTS / name).write_text("\n".join(lines) + "\n")
    enrichment = {f'{item["type"]}:{key}': {k: item[k] for k in ("type", "value", "confidence", "first_seen",
                                                                   "last_seen", "expires", "sources")}
                  for item in active for key in cdb_key(item)}
    (LISTS / "soc-ti-index.json").write_text(json.dumps(enrichment, separators=(",", ":")))
    INDEX.write_text(json.dumps({"generated": iso(now()), "indicators": indicators}, indent=0))
    summary = {"active": len(active), "expired": expired, "total": len(indicators),
               "by_type": {kind: sum(1 for i in active if i["type"] == kind) for kind in ("ipv4", "domain", "url", "sha256")},
               "sources": stats}
    EVENTS.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with EVENTS.open("a") as stream:
        stream.write(json.dumps({"soc_ti": {"event": "feed_update", "time": iso(now()), **{
            key: summary[key] for key in ("active", "expired", "total")}, "by_type": summary["by_type"]}}) + "\n")
        for name, stat in stats.items():
            stream.write(json.dumps({"soc_ti": {"event": "source_update", "time": iso(now()), "source": name,
                                                **stat}}) + "\n")
    return summary


def deploy():
    """Install the lists in the running manager and hot-reload the ruleset."""
    for path in sorted(LISTS.glob("soc-ti-*")):
        subprocess.run([health.PODMAN, "exec", "-i", health.MANAGER, "sh", "-c",
                        f'cat > /var/ossec/etc/lists/.{path.name}.new && chown root:wazuh /var/ossec/etc/lists/.{path.name}.new '
                        f'&& chmod 0640 /var/ossec/etc/lists/.{path.name}.new && '
                        f'mv -f /var/ossec/etc/lists/.{path.name}.new /var/ossec/etc/lists/{path.name}'],
                       input=path.read_bytes(), check=True, timeout=60)
    return health.api("/manager/analysisd/reload", method="PUT", timeout=60)


def watch(kind, value, ttl, reason):
    entries = json.loads(LAB.read_text()) if LAB.exists() else []
    normalized = normalize(kind, value, lab=True)
    if not normalized or ttl > 86400:
        raise ValueError("Invalid lab indicator or TTL above one day")
    added = now()
    entries = [entry for entry in entries if (entry["type"], entry["value"]) != (kind, normalized)]
    entries.append({"type": kind, "value": normalized, "added": iso(added),
                    "expires": iso(added + timedelta(seconds=ttl)), "reason": reason})
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    LAB.write_text(json.dumps(entries, indent=1))
    return entries[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    updater = commands.add_parser("update")
    updater.add_argument("--offline", action="store_true")
    updater.add_argument("--no-deploy", action="store_true")
    watcher = commands.add_parser("watch")
    watcher.add_argument("type", choices=("ipv4", "domain", "sha256"))
    watcher.add_argument("value")
    watcher.add_argument("--ttl", type=int, required=True)
    watcher.add_argument("--reason", required=True)
    commands.add_parser("status")
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "watch":
        print(json.dumps(watch(args.type, args.value, args.ttl, args.reason)))
        return 0
    if args.command == "status":
        data = json.loads(INDEX.read_text())
        active = [item for item in data["indicators"] if item["active"]]
        print(json.dumps({"generated": data["generated"], "active": len(active),
                          "expired": len(data["indicators"]) - len(active),
                          "lab_validation": [i for i in active if i["sources"][0]["source"] == "lab-validation"]}, indent=1))
        return 0
    indicators, stats, expired = build(args.offline)
    summary = publish(indicators, stats, expired)
    if not args.no_deploy:
        summary["reload"] = deploy()["message"]
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        sys.exit(f"{type(exc).__name__}: {exc}")
