#!/usr/bin/env python3
"""Bounded load, latency, resource and recovery measurements for the SOC pipeline.

  perf_test.py stages [--rates 25,50,100,200,400] [--seconds 30]
  perf_test.py recovery            restart the manager, then the indexer, during steady load

Events travel the real path: soc-linux logcollector -> agent -> relay-free loopback channel ->
manager (decode, rule 100950) -> Filebeat -> indexer. The indexer stamps soc_ingest_time through a
final pipeline, so every alert carries source, manager and indexing times. Stage documents are
deleted after measurement to keep disk use bounded; only the measurements are kept.
"""

import argparse
from contextlib import suppress
from datetime import datetime, timezone
import json
import secrets
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

import health

ROOT = health.ROOT
VM = str(ROOT / "scripts/linux_vm.sh")
PIPELINE = "soc-ingest-time"


WAZUH_PIPELINE = "filebeat-7.10.2-wazuh-alerts-pipeline"
STAMP = {"set": {"field": "soc_ingest_time", "value": "{{_ingest.timestamp}}", "tag": "enterprise-soc-ingest-time"}}


def ensure_pipeline():
    """Stamp indexing time inside Wazuh's own alerts pipeline.

    The pipeline reroutes each alert to its daily index with date_index_name, and OpenSearch does not run
    the destination index's final_pipeline for rerouted documents, so the stamp must live here.
    """
    pipeline = health.indexer(f"/_ingest/pipeline/{WAZUH_PIPELINE}")[WAZUH_PIPELINE]
    if not any(processor.get("set", {}).get("tag") == STAMP["set"]["tag"] for processor in pipeline["processors"]):
        pipeline["processors"].append(STAMP)
        health.indexer(f"/_ingest/pipeline/{WAZUH_PIPELINE}", method="PUT", payload=pipeline)
    health.indexer("/_template/soc-ingest-time", method="PUT", payload={
        "index_patterns": ["wazuh-alerts-4.x-*"], "order": 10,
        "mappings": {"properties": {"soc_ingest_time": {"type": "date"}}}})
    for row in health.indexer("/_cat/indices/wazuh-alerts-4.x-*?format=json&h=index"):
        health.indexer(f"/{row['index']}/_mapping", method="PUT",
                       payload={"properties": {"soc_ingest_time": {"type": "date"}}})
        health.indexer(f"/{row['index']}/_settings", method="PUT", payload={"index.final_pipeline": None})


def clock_offset():
    before = time.time()
    guest = float(subprocess.run([VM, "ssh", "date -u +%s.%N"], capture_output=True, text=True, check=True).stdout)
    after = time.time()
    return guest - (before + after) / 2


def cgroup_cpu():
    """CPU seconds used so far by each central container, from cgroup v2 cpu.stat."""
    usage = {}
    for name in (health.MANAGER, health.INDEXER, health.DASHBOARD):
        pid = subprocess.run([health.PODMAN, "inspect", "--format", "{{.State.Pid}}", name], capture_output=True,
                             text=True, timeout=10).stdout.strip()
        try:
            group = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::", 1)[1]
            stat = Path(f"/sys/fs/cgroup{group}/cpu.stat").read_text()
            usage[name] = int(next(line.split()[1] for line in stat.splitlines() if line.startswith("usage_usec"))) / 1e6
        except (OSError, IndexError, StopIteration):
            usage[name] = None
    return usage


def podman_stats():
    result = subprocess.run([health.PODMAN, "stats", "--no-stream", "--format", "json",
                             health.MANAGER, health.INDEXER, health.DASHBOARD], capture_output=True, text=True, timeout=30)
    rows = json.loads(result.stdout or "[]")
    out = {}
    for row in rows:
        name = row.get("name") or row.get("Name")
        cpu = str(row.get("cpu_percent") or row.get("CPU", "0")).rstrip("%")
        mem = str(row.get("mem_usage") or row.get("MemUsage", "")).split("/")[0].strip()
        out[name] = {"cpu_percent": float(cpu or 0), "memory": mem}
    return out


def queue_usage():
    stats = health.api("/manager/daemons/stats?daemons_list=wazuh-analysisd")["data"]["affected_items"][0]["metrics"]
    queues = stats["queues"]
    return {name: queues[name]["usage"] for name in ("others", "alerts", "archives") if name in queues}, \
        stats["events"].get("processed")


def sampler(stop, samples):
    while not stop.is_set():
        try:
            samples.append({"t": time.time(), "containers": podman_stats(), "queues": queue_usage()[0]})
        except Exception as exc:  # noqa: BLE001 - keep sampling during restarts
            samples.append({"t": time.time(), "error": type(exc).__name__})
        stop.wait(3)


def stage_query(run, stage):
    return {"bool": {"filter": [{"term": {"rule.id": "100950"}},
                               {"term": {"data.soc_load.run": run}},
                               {"term": {"data.soc_load.stage": stage}}]}}


def percentiles(values):
    if not values:
        return None
    ordered = sorted(values)
    pick = lambda q: round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 3)
    return {"p50": pick(0.50), "p95": pick(0.95), "p99": pick(0.99), "max": round(ordered[-1], 3),
            "mean": round(statistics.fmean(ordered), 3)}


def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00").replace("+0000", "+00:00")).timestamp()


def read_stage(query, expected, offset):
    """Count the exact source sequence IDs from a stable index snapshot."""
    result = health.indexer("/wazuh-alerts-4.x-*/_search?scroll=2m", method="POST", payload={
        "size": 1000, "sort": ["_doc"], "query": query,
        "_source": ["timestamp", "soc_ingest_time", "data.soc_load"]}, timeout=60)
    scroll_id = result.get("_scroll_id")
    seen = set()
    documents = duplicates = unexpected = 0
    source_to_manager, manager_to_index, end_to_end = [], [], []
    try:
        while True:
            if result.get("timed_out") or result.get("_shards", {}).get("failed"):
                raise RuntimeError("The indexer returned a partial load-stage snapshot")
            hits = result["hits"]["hits"]
            if not hits:
                break
            for hit in hits:
                documents += 1
                doc = hit["_source"]
                load = doc.get("data", {}).get("soc_load", {})
                raw_seq = str(load.get("seq"))
                seq = int(raw_seq) if raw_seq.isascii() and raw_seq.isdecimal() else -1
                if not 0 <= seq < expected:
                    unexpected += 1
                    continue
                if seq in seen:
                    duplicates += 1
                seen.add(seq)
                sent = float(load["sent"]) - offset
                alert = stamp(doc["timestamp"])
                source_to_manager.append(alert - sent)
                if doc.get("soc_ingest_time"):
                    indexed = stamp(doc["soc_ingest_time"])
                    manager_to_index.append(indexed - alert)
                    end_to_end.append(indexed - sent)
            if not scroll_id:
                raise RuntimeError("The indexer omitted the load-stage scroll ID")
            result = health.indexer("/_search/scroll", method="POST",
                                    payload={"scroll_id": scroll_id, "scroll": "2m"}, timeout=60)
            scroll_id = result["_scroll_id"]
    finally:
        if scroll_id:
            with suppress(RuntimeError):
                health.indexer("/_search/scroll", method="DELETE", payload={"scroll_id": [scroll_id]}, timeout=20)
    return {"generated": expected, "indexed_unique": len(seen), "indexed_documents": documents,
            "missing": expected - len(seen), "duplicates": duplicates, "unexpected_documents": unexpected,
            "latency_sample": len(source_to_manager),
            "completeness_pct": round(100 * len(seen) / expected, 3) if expected else None,
            "latency_seconds": {"source_to_manager": percentiles(source_to_manager),
                                "manager_to_indexer": percentiles(manager_to_index),
                                "end_to_end": percentiles(end_to_end)}}


def measure(run, stage, expected, offset, deadline=150):
    end = time.monotonic() + deadline
    query = stage_query(run, stage)
    observed = None
    while time.monotonic() < end:
        total = health.indexer("/wazuh-alerts-4.x-*/_count", method="POST", payload={"query": query}, timeout=20)["count"]
        if total >= expected and (observed is None or total != observed["indexed_documents"]):
            observed = read_stage(query, expected, offset)
            if observed["missing"] == 0:
                return observed
        time.sleep(4)
    return read_stage(query, expected, offset)


def cleanup(run):
    """Delete measured documents. The source log is never truncated mid-test: the agent tracks its offset."""
    health.indexer("/wazuh-alerts-4.x-*/_delete_by_query?refresh=true&conflicts=proceed", method="POST",
                   payload={"query": {"bool": {"filter": [{"term": {"rule.id": "100950"}},
                                                          {"term": {"data.soc_load.run": run}}]}}}, timeout=120)


def reset_source():
    """Truncate the load log and restart the agent so it resumes from the end (only-future-events)."""
    subprocess.run([VM, "ssh", "sudo truncate -s 0 /var/log/soc-lab/load.jsonl && sudo systemctl restart wazuh-agent"],
                   check=True, timeout=60)
    for _ in range(40):
        try:
            health.checks("soc-linux")
            return
        except Exception:  # noqa: BLE001
            time.sleep(3)
    raise RuntimeError("soc-linux agent did not reconnect after the load-log reset")


def index_bytes():
    rows = health.indexer("/_cat/indices/wazuh-alerts-4.x-*?format=json&bytes=b&h=index,store.size")
    return sum(int(row["store.size"] or 0) for row in rows)


def stages(rates, seconds):
    ensure_pipeline()
    reset_source()
    subprocess.run([VM, "put", str(ROOT / "endpoints/linux/loadgen.py")], check=True, timeout=60)
    run = secrets.token_hex(4)
    offset = clock_offset()
    report = {"run": run, "clock_offset_seconds": round(offset, 3), "stages": []}
    for rate in rates:
        stage = f"eps{rate}"
        before_bytes, (_, processed_before) = index_bytes(), queue_usage()
        stop, samples = threading.Event(), []
        thread = threading.Thread(target=sampler, args=(stop, samples), daemon=True)
        thread.start()
        started = time.time()
        cpu_before = cgroup_cpu()
        output = subprocess.run([VM, "ssh", f"sudo /usr/bin/python3 /home/soc/loadgen.py {run} {stage} {rate} {seconds}"],
                                capture_output=True, text=True, check=True, timeout=seconds + 120)
        generated = json.loads(output.stdout)
        cpu_after, generation_seconds = cgroup_cpu(), generated["seconds"]
        result = measure(run, stage, generated["sent"], offset)
        stop.set()
        thread.join()
        _, processed_after = queue_usage()
        # Average CPU during generation, as a percentage of one core, from cgroup usage deltas.
        cpu = {name: round(100 * (cpu_after[name] - cpu_before[name]) / generation_seconds, 1)
               if cpu_after.get(name) is not None and cpu_before.get(name) is not None else None
               for name in (health.MANAGER, health.INDEXER, health.DASHBOARD)}
        queue_peak = max((max(s["queues"].values()) for s in samples if s.get("queues")), default=None)
        row = {"stage": stage, "target_eps": rate, "generated": generated["sent"],
               "achieved_generation_eps": round(generated["sent"] / generated["seconds"], 1),
               "throughput_alerts_per_second": round(result["indexed_unique"] / max(1.0, time.time() - started), 1),
               "analysisd_events_processed_delta": (processed_after or 0) - (processed_before or 0),
               "avg_cpu_percent_of_core": cpu, "peak_queue_usage": queue_peak,
               "memory_samples": [s["containers"] for s in samples if "containers" in s][-1:],
               "index_bytes_delta": index_bytes() - before_bytes, **result}
        report["stages"].append(row)
        print(f'{stage}: {row["indexed_unique"]}/{row["generated"]} indexed ({row["completeness_pct"]}%), '
              f'e2e p95 {(row["latency_seconds"]["end_to_end"] or {}).get("p95")}s, manager CPU '
              f'{cpu.get(health.MANAGER)}% of a core, indexer {cpu.get(health.INDEXER)}%, queue peak {queue_peak}', flush=True)
        cleanup(run)
        time.sleep(5)
    reset_source()
    return report


def recovery():
    ensure_pipeline()
    reset_source()
    subprocess.run([VM, "put", str(ROOT / "endpoints/linux/loadgen.py")], check=True, timeout=60)
    run = secrets.token_hex(4)
    offset = clock_offset()
    report = {"run": run, "scenarios": []}
    for target in (health.MANAGER, health.INDEXER):
        stage = "restart-" + target.rsplit("-", 1)[-1]
        rate, seconds = 20, 75
        generator = subprocess.Popen([VM, "ssh", f"sudo /usr/bin/python3 /home/soc/loadgen.py {run} {stage} {rate} {seconds}"],
                                     stdout=subprocess.PIPE, text=True)
        time.sleep(15)
        down = time.time()
        subprocess.run([health.PODMAN, "restart", target], check=True, capture_output=True, timeout=240)
        ready = None
        for _ in range(120):
            try:
                health.checks("soc-linux")
                ready = time.time()
                break
            except Exception:  # noqa: BLE001
                time.sleep(2)
        output, _ = generator.communicate(timeout=seconds + 120)
        generated = json.loads(output.strip().splitlines()[-1])
        result = measure(run, stage, generated["sent"], offset, deadline=300)
        row = {"scenario": stage, "restarted": target, "service_recovery_seconds": round(ready - down, 1) if ready else None,
               **result}
        report["scenarios"].append(row)
        print(f'{stage}: recovered in {row["service_recovery_seconds"]}s; {row["indexed_unique"]}/{row["generated"]} '
              f'events indexed ({row["completeness_pct"]}%), {row["duplicates"]} duplicates', flush=True)
    cleanup(run)
    reset_source()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    staged = commands.add_parser("stages")
    staged.add_argument("--rates", default="25,50,100,200,400")
    staged.add_argument("--seconds", type=int, default=30)
    commands.add_parser("recovery")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = stages([int(rate) for rate in args.rates.split(",")], args.seconds) if args.command == "stages" else recovery()
    target = args.report or ROOT / "local-results" / f"perf-{args.command}-{report['run']}.json"
    target.write_text(json.dumps(report, indent=1) + "\n")
    print(f"Report: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
