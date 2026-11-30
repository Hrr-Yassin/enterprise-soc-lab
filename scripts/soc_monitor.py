#!/usr/bin/env python3
"""Operational health checks for the Enterprise SOC lab.

  soc_monitor.py run      run every check once, emit events for Wazuh and metrics for the dashboard

Each run writes one summary event and one event per non-ok check to restricted/host-events/health.jsonl
(read by the manager and alerted by the soc_health rules) and one metrics document to soc-metrics.
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import health

ROOT = health.ROOT
EVENTS = ROOT / "restricted/host-events/health.jsonl"
SENSOR_EVE = ROOT / "restricted/sensor/log/eve.json"
RULES_BASELINE = {"enabled": 4584, "custom_min": 70}
AGENTS = ("soc-linux", "lab-dc01", "lab-ws01")
TIMERS = ("soc-monitor", "soc-triage", "soc-ti-update", "soc-backup")
PROBE_ERRORS = (RuntimeError, OSError, KeyError, ValueError, TypeError, AttributeError, subprocess.SubprocessError)


def run(*command, timeout=20):
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout)


def check(name, status, value=None, detail=""):
    return {"check": name, "status": status, "value": value, "detail": detail}


def services():
    rows = []
    for name in (health.MANAGER, health.INDEXER, health.DASHBOARD):
        state = run(health.PODMAN, "container", "inspect", "--format", "{{.State.Running}}", name).stdout.strip()
        rows.append(check(f"service {name}", "ok" if state == "true" else "critical", state))
    sensor = run("systemctl", "is-active", "enterprise-soc-sensor.service").stdout.strip()
    rows.append(check("service bridge sensor", "ok" if sensor == "active" else "critical", sensor))
    relay = run("systemctl", "--user", "is-active", "enterprise-soc-agent-relay.socket").stdout.strip()
    rows.append(check("service agent relay", "ok" if relay == "active" else "critical", relay))
    guest = run(str(ROOT / "scripts/linux_vm.sh"), "status")
    rows.append(check("guest soc-linux", "ok" if guest.returncode == 0 else "critical", guest.returncode))
    for domain in ("idlab-dc01", "win11"):
        state = run("virsh", "-c", "qemu:///system", "domstate", domain).stdout.strip()
        rows.append(check(f"guest {domain}", "ok" if state == "running" else "warning", state))
    return rows, {}


def agents():
    rows, metrics = [], {}
    items = health.api("/agents?select=name,status,lastKeepAlive&limit=100")["data"]["affected_items"]
    for name in AGENTS:
        item = next((entry for entry in items if entry["name"] == name), None)
        status = item["status"] if item else "missing"
        rows.append(check(f"agent {name}", "ok" if status == "active" else "critical", status))
        metrics[f"agent_{name}_active"] = int(status == "active")
    return rows, metrics


def indexer():
    cluster = health.indexer("/_cluster/health")
    status = {"green": "ok", "yellow": "ok", "red": "critical"}.get(cluster["status"], "critical")
    blocks = health.indexer("/_cluster/settings?flat_settings=true")["persistent"].get("cluster.blocks.create_index")
    rows = [check("indexer cluster", status, cluster["status"], f'{cluster["unassigned_shards"]} unassigned replica shards '
                  "are expected on a single node"),
            check("indexer index creation", "critical" if blocks == "true" else "ok", blocks or "allowed")]
    return rows, {"indexer_unassigned_shards": cluster["unassigned_shards"], "indexer_active_shards": cluster["active_shards"]}


def certificates():
    rows, soonest = [], None
    for path in sorted((health.STATE / "pki").glob("*.pem")):
        result = run("openssl", "x509", "-in", str(path), "-noout", "-enddate")
        if result.returncode:
            continue
        end = datetime.strptime(result.stdout.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (end - datetime.now(timezone.utc)).days
        soonest = days if soonest is None else min(soonest, days)
        rows.append(check(f"certificate {path.stem}", "critical" if days < 7 else "warning" if days < 30 else "ok", days,
                          f"expires {end.date()}"))
    if not rows:
        rows.append(check("certificates", "critical", None, "no X.509 certificates found"))
    return rows, {"certificate_days_remaining_min": soonest}


def resources():
    usage = shutil.disk_usage(ROOT)
    free_gb = usage.free / 1e9
    memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    available_gb = int(memory["MemAvailable"].split()[0]) / 1e6
    pressure = {}
    for resource in ("cpu", "memory"):
        text = Path(f"/proc/pressure/{resource}").read_text()
        pressure[resource] = float(re.search(r"^some .*?avg60=([\d.]+)", text, re.M).group(1))
    load = os.getloadavg()[0] / os.cpu_count()
    rows = [check("host disk free", "critical" if free_gb < 6 else "warning" if free_gb < 10 else "ok", round(free_gb, 1),
                  "the indexer stops allocating shards below 6 GB"),
            check("host memory available", "critical" if available_gb < 1.5 else "warning" if available_gb < 3 else "ok",
                  round(available_gb, 1)),
            check("memory pressure", "critical" if pressure["memory"] > 40 else "warning" if pressure["memory"] > 10 else "ok",
                  pressure["memory"], "PSI some avg60 (%)"),
            check("cpu saturation", "warning" if pressure["cpu"] > 60 or load > 1.5 else "ok", pressure["cpu"],
                  f"PSI some avg60 (%), load per CPU {load:.2f}")]
    return rows, {"disk_free_gb": round(free_gb, 2), "memory_available_gb": round(available_gb, 2),
                  "psi_memory_avg60": pressure["memory"], "psi_cpu_avg60": pressure["cpu"],
                  "load_per_cpu": round(load, 3)}


def sensor_freshness():
    try:
        age = round(time.time() - SENSOR_EVE.stat().st_mtime)
    except FileNotFoundError:
        age = None
    # Suricata writes stats every five minutes, so ten minutes of silence indicates an interruption.
    status = "ok" if age is not None and age < 600 else "critical"
    return [check("sensor telemetry freshness", status, age, "seconds since the last EVE write")], {
        "sensor_eve_age_seconds": age,
    }


def telemetry():
    metrics = {}
    since = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    query = {"size": 0, "track_total_hits": True, "query": {"range": {"timestamp": {"gte": since}}},
             "aggs": {"agents": {"terms": {"field": "agent.name", "size": 20}}}}
    result = health.indexer("/wazuh-alerts-4.x-*/_search", method="POST", payload=query, timeout=20)
    buckets = {bucket["key"]: bucket["doc_count"] for bucket in result["aggregations"]["agents"]["buckets"]}
    metrics["alerts_last_30m"] = result["hits"]["total"]["value"]
    for name in AGENTS:
        metrics[f"alerts_30m_{name}"] = buckets.get(name, 0)
    return [], metrics


def queues():
    stats = health.api("/manager/daemons/stats?daemons_list=wazuh-analysisd,wazuh-remoted")["data"]["affected_items"]
    rows, metrics = [], {}
    for item in stats:
        if item.get("name") == "wazuh-analysisd":
            queues_ = item["metrics"]["queues"]
            for name in ("eventchannel", "syscheck", "others", "alerts", "archives"):
                entry = queues_.get(name) or {}
                if entry.get("size"):
                    usage = round(100 * entry.get("usage", 0), 2) if entry.get("usage", 0) <= 1 else entry.get("usage")
                    metrics[f"analysisd_queue_{name}_usage_pct"] = usage
                    rows.append(check(f"analysisd {name} queue", "critical" if usage > 90 else "warning" if usage > 70
                                      else "ok", usage, f"of {entry['size']}"))
            events = item["metrics"].get("events", {})
            metrics["analysisd_events_processed"] = events.get("processed")
            metrics["analysisd_events_received"] = events.get("received")

            def total(node):
                return node if isinstance(node, (int, float)) else sum(total(value) for value in node.values()) \
                    if isinstance(node, dict) else 0
            dropped = total((events.get("received_breakdown") or {}).get("dropped_breakdown") or {})
            metrics["analysisd_events_dropped"] = dropped
            rows.append(check("analysisd dropped events", "warning" if dropped else "ok", dropped))
        if item.get("name") == "wazuh-remoted":
            queue = item["metrics"].get("queues", {}).get("received", {})
            if queue.get("size"):
                usage = round(100 * queue.get("usage", 0), 2)
                metrics["remoted_queue_usage_pct"] = usage
                rows.append(check("remoted receive queue", "critical" if usage > 90 else "warning" if usage > 70 else "ok",
                                  usage))
    return rows, metrics


def ingestion():
    result = run(health.PODMAN, "exec", health.MANAGER, "filebeat", "test", "output", timeout=40)
    ok = result.returncode == 0 and "talk to server... OK" in result.stdout
    return [check("ingestion filebeat to indexer", "ok" if ok else "critical", result.returncode)], {}


def ruleset():
    probe = ("from wazuh.rule import get_rules\nimport json\nprint(json.dumps([get_rules(status='enabled', limit=1)"
             ".total_affected_items, get_rules(filename=['enterprise_soc.xml'], limit=1).total_affected_items]))")
    result = run(health.PODMAN, "exec", health.MANAGER, "/var/ossec/framework/python/bin/python3", "-c", probe, timeout=90)
    if result.returncode:
        return [check("ruleset integrity", "critical", result.returncode, "manager probe failed")], {}
    lines = result.stdout.splitlines()
    if not lines or not lines[-1].strip():
        return [check("ruleset integrity", "critical", None, "manager probe returned no rule counts")], {}
    enabled, custom = json.loads(lines[-1])
    if type(enabled) is not int or type(custom) is not int:
        raise ValueError("manager probe returned invalid rule counts")
    ok = enabled >= RULES_BASELINE["enabled"] and custom >= RULES_BASELINE["custom_min"]
    return [check("ruleset integrity", "ok" if ok else "critical", enabled, f"{custom} custom rules")], \
        {"rules_enabled": enabled, "rules_custom": custom}


def timers():
    rows = []
    for name in TIMERS:
        timer = run("systemctl", "--user", "show", "-p", "LoadState", "-p", "ActiveState", "-p",
                    "LastTriggerUSecMonotonic", f"{name}.timer")
        state = dict(line.split("=", 1) for line in timer.stdout.splitlines() if "=" in line)
        if timer.returncode or state.get("LoadState") != "loaded":
            rows.append(check(f"timer {name}", "warning", None, "timer unavailable"))
        elif state.get("ActiveState") != "active":
            rows.append(check(f"timer {name}", "warning", state.get("ActiveState"), "timer not running"))
        elif state.get("LastTriggerUSecMonotonic") in {None, "", "0", "n/a"}:
            rows.append(check(f"timer {name}", "warning", None, "no trigger observed since the user manager started"))
        else:
            rows.append(check(f"timer {name}", "ok", "active"))
        job = run("systemctl", "--user", "show", "-p", "Result", "-p", "ActiveState", "-p", "LoadState",
                  f"{name}.service")
        result = dict(line.split("=", 1) for line in job.stdout.splitlines() if "=" in line)
        if job.returncode or result.get("LoadState") != "loaded" or not result.get("Result"):
            rows.append(check(f"job {name}", "warning", None, "job result unavailable"))
            continue
        rows.append(check(f"job {name}", "critical" if result["Result"] != "success" or
                          result.get("ActiveState") == "failed" else "ok", result["Result"]))
    return rows, {}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("run",))
    parser.parse_args()
    started = time.monotonic()
    rows, metrics = [], {}
    for collector in (services, agents, indexer, certificates, resources, sensor_freshness, telemetry,
                      queues, ruleset, ingestion, timers):
        try:
            found, values = collector()
        except PROBE_ERRORS as exc:
            found, values = [check(collector.__name__, "critical", None, f"check failed: {type(exc).__name__}")], {}
        rows += found
        metrics.update(values)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    counts = {status: sum(row["status"] == status for row in rows) for status in ("ok", "warning", "critical")}
    EVENTS.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    with EVENTS.open("a") as stream:
        stream.write(json.dumps({"soc_health": {"event": "summary", "time": now, **counts}}) + "\n")
        for row in rows:
            if row["status"] != "ok":
                stream.write(json.dumps({"soc_health": {"event": "check", "time": now, **row}}) + "\n")
    document = {"timestamp": now, "kind": "health", **metrics, **{f"checks_{k}": v for k, v in counts.items()},
                "duration_seconds": round(time.monotonic() - started, 2)}
    for row in rows:
        print(f'{row["status"]:<8} {row["check"]:<36} {row["value"]}  {row["detail"]}')
    print(json.dumps(counts), flush=True)
    try:
        health.indexer("/soc-metrics/_doc", method="POST", payload=document, timeout=20)
    except PROBE_ERRORS as exc:
        print(f"Health metrics could not be indexed ({type(exc).__name__}). Local report: {EVENTS}",
              file=sys.stderr)
        return 1
    return int(counts["critical"] > 0)


if __name__ == "__main__":
    sys.exit(main())
