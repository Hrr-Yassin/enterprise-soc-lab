#!/usr/bin/env python3
"""Compute SOC KPIs from evidence, with the provenance of every number.

  kpi.py compute RUN [RUN ...]    campaign runs used for detection-time and accuracy KPIs

Provenance labels:
  measured-live        from live operation of the lab (alerts, health runs, load tests)
  measured-simulation  measured on the lab's own controlled exercises and simulated analyst workflow
  estimated            derived or bounded rather than directly observed
"""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import statistics
import sys

import health

ROOT = health.ROOT


def percentiles(values):
    if not values:
        return None
    ordered = sorted(values)
    pick = lambda q: round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 3)
    return {"n": len(ordered), "p50": pick(0.5), "p95": pick(0.95), "p99": pick(0.99),
            "mean": round(statistics.fmean(ordered), 3)}


def agg(index, query, field, size=20):
    body = {"size": 0, "query": query, "aggs": {"x": {"terms": {"field": field, "size": size}}}}
    result = health.indexer(f"/{index}/_search?allow_no_indices=true", method="POST", payload=body, timeout=30)
    return {str(bucket["key"]): bucket["doc_count"] for bucket in result["aggregations"]["x"]["buckets"]}


def compute(runs):
    now = datetime.now(timezone.utc)
    kpis = {"generated": now.isoformat(), "campaign_runs": runs}
    rows = []
    for run in runs:
        rows += json.loads((ROOT / "local-results" / f"campaign-{run}" / "campaign.json").read_text())["detections"]
    host_rows = [row for row in rows if row["detection_latency_seconds"] is not None and row["detection_latency_seconds"] >= 0]
    kpis["mttd_seconds"] = {"provenance": "measured-simulation",
                            "definition": "exercise action finished to first indexed target alert",
                            **(percentiles([row["detection_latency_seconds"] for row in host_rows]) or {"n": 0})}
    positives = len(rows)
    detected = sum(bool(row["positive_alerts"]) for row in rows)
    observed_controls = [row for row in rows if row["control_receipt"]["received"] and row["control_receipt"]["settled"]]
    control_hits = sum(bool(row["control_alerts"]) for row in observed_controls)
    kpis["false_negative_rate"] = {"provenance": "measured-simulation", "labelled_positives": positives,
                                   "missed": positives - detected,
                                   "rate": round((positives - detected) / positives, 4) if positives else None}
    kpis["false_positive_rate_on_controls"] = {
        "provenance": "measured-simulation",
        "negative_controls": len(observed_controls),
        "unobserved_controls": len(rows) - len(observed_controls),
        "controls_that_alerted": control_hits,
        "rate": round(control_hits / len(observed_controls), 4) if observed_controls else None,
    }
    since = (now - timedelta(hours=24)).isoformat()
    base = {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}]}}
    severity = agg("wazuh-alerts-4.x-*", base, "rule.level", 20)
    kpis["alert_severity_distribution_24h"] = {"provenance": "measured-live", "by_level": severity,
                                               "total": sum(severity.values())}
    custom = {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}, {"term": {"rule.groups": "soc_lab"}},
                                  {"range": {"rule.level": {"gte": 7}}}]}}
    body = {"size": 2000, "_source": ["rule.id", "data", "syscheck", "full_log", "agent.name"], "query": custom}
    alerts = health.indexer("/wazuh-alerts-4.x-*/_search", method="POST", payload=body, timeout=60)["hits"]["hits"]
    import socctl
    unexplained = [hit for hit in alerts if socctl.label_for(hit["_source"], "auto") == "native"]
    kpis["unexplained_detection_alerts_24h"] = {
        "provenance": "measured-live",
        "definition": "custom detections (level 7+) not attributable to lab exercises; each one needs triage",
        "count": len(unexplained), "of_total_detection_alerts": len(alerts),
        "by_rule": dict(Counter(hit["_source"]["rule"]["id"] for hit in unexplained))}
    cases = agg("soc-cases", {"match_all": {}}, "status")
    labels = agg("soc-cases", {"match_all": {}}, "label")
    priorities = agg("soc-cases", {"match_all": {}}, "priority")
    closed = health.indexer("/soc-cases/_search", method="POST", timeout=30,
                            payload={"size": 200, "query": {"term": {"status": "closed"}}})["hits"]["hits"]
    kpis["incident_status_distribution"] = {"provenance": "measured-simulation", "by_status": cases,
                                            "by_priority": priorities, "by_label": labels}
    kpis["mttr_seconds"] = {"provenance": "measured-simulation",
                            "definition": "first alert to resolution for closed cases (scripted analyst workflow, "
                                          "includes idle time while waiting for the operator)",
                            **(percentiles([hit["_source"]["mttr_seconds"] for hit in closed
                                            if hit["_source"].get("mttr_seconds") is not None]) or {"n": 0})}
    status = json.loads((ROOT / "docs/evidence/detections-status.json").read_text())
    techniques = sorted({t for row in status["detections"] if row["state"] == "native-verified" for t in row["mitre"]})
    kpis["detection_coverage"] = {"provenance": "measured-simulation", **status["summary"],
                                  "attack_techniques_with_native_evidence": len(techniques), "techniques": techniques}
    health_docs = health.indexer("/soc-metrics/_search", method="POST", timeout=30, payload={
        "size": 2000, "query": {"bool": {"filter": [{"term": {"kind": "health"}},
                                                     {"range": {"timestamp": {"gte": since}}}]}}})["hits"]["hits"]
    availability = {}
    for agent in ("soc-linux", "lab-dc01", "lab-ws01"):
        values = [hit["_source"].get(f"agent_{agent}_active") for hit in health_docs
                  if hit["_source"].get(f"agent_{agent}_active") is not None]
        availability[agent] = round(100 * sum(values) / len(values), 2) if values else None
    kpis["endpoint_availability_pct_24h"] = {"provenance": "measured-live", "health_runs": len(health_docs),
                                             "by_agent": availability}
    perf = sorted((ROOT / "local-results").glob("perf-stages-*.json"), key=lambda path: (path.stat().st_mtime_ns, path.name))
    recovery = sorted((ROOT / "local-results").glob("perf-recovery-*.json"), key=lambda path: (path.stat().st_mtime_ns, path.name))
    if perf:
        report = json.loads(perf[-1].read_text())
        kpis["alert_processing"] = {"provenance": "measured-live", "run": report["run"], "stages": [
            {"stage": stage["stage"], "completeness_pct": stage["completeness_pct"],
             "latency_seconds": stage["latency_seconds"], "avg_cpu_percent_of_core": stage.get("avg_cpu_percent_of_core")}
            for stage in report["stages"]]}
    if recovery:
        report = json.loads(recovery[-1].read_text())
        kpis["telemetry_completeness_through_restarts"] = {"provenance": "measured-live", "run": report["run"],
            "scenarios": [{key: row[key] for key in ("scenario", "service_recovery_seconds", "completeness_pct",
                                                    "duplicates")} for row in report["scenarios"]]}
    output = ROOT / "docs/evidence/kpis.json"
    output.write_text(json.dumps(kpis, indent=1) + "\n")
    return kpis


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("compute",))
    parser.add_argument("runs", nargs="+")
    args = parser.parse_args()
    kpis = compute(args.runs)
    print(json.dumps({key: value for key, value in kpis.items() if key in
                      ("mttd_seconds", "false_negative_rate", "false_positive_rate_on_controls", "mttr_seconds",
                       "unexplained_detection_alerts_24h", "endpoint_availability_pct_24h")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
