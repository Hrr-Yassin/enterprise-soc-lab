#!/usr/bin/env python3
"""Build, import and capture the Enterprise SOC dashboards in the real Wazuh dashboard.

  soc_dashboards.py publish            push detection status, TI indicators and KPIs to their indices
  soc_dashboards.py import [--capture DIR] [--headed]

Every panel reads live indices: wazuh-alerts-4.x-*, soc-cases, soc-actions, soc-audit, soc-metrics,
soc-hunts, soc-detections and soc-ti-indicators. Nothing is fabricated. Simulated exercise data is
labelled as such (case label, rule groups) and panel titles say what they show.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import dashboard as legacy
import health

ROOT = health.ROOT
VERSION = legacy.VERSION
PATTERNS = {
    "enterprise-soc-alerts": ("wazuh-alerts-4.x-*", "timestamp"),
    "soc-pattern-cases": ("soc-cases", "created"),
    "soc-pattern-actions": ("soc-actions", "requested_at"),
    "soc-pattern-audit": ("soc-audit", "time"),
    "soc-pattern-metrics": ("soc-metrics", "timestamp"),
    "soc-pattern-hunts": ("soc-hunts", "timestamp"),
    "soc-pattern-detections": ("soc-detections", None),
    "soc-pattern-ti": ("soc-ti-indicators", None),
}
COLORS = {"critical": "#BD271E", "high": "#E7664C", "medium": "#D6BF57", "low": "#54B399"}


def ref(pattern):
    return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": pattern}]


def source(query, pattern=True):
    body = {"query": {"language": "kuery", "query": query}, "filter": []}
    if pattern:
        body["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {"searchSourceJSON": json.dumps(body)}


def vis(object_id, title, kind, params, aggs, query="", pattern="enterprise-soc-alerts"):
    state = {"title": title, "type": kind, "params": params, "aggs": aggs}
    return {"id": object_id, "type": "visualization", "references": ref(pattern) if pattern else [],
            "attributes": {"title": title, "visState": json.dumps(state), "uiStateJSON": "{}", "description": "",
                           "kibanaSavedObjectMeta": source(query, pattern=bool(pattern))}}


def count():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def metric_agg(kind, field, label):
    return {"id": "1", "enabled": True, "type": kind, "schema": "metric", "params": {"field": field, "customLabel": label}}


def terms(field, size=8, schema="segment", agg_id="2", label=None):
    params = {"field": field, "size": size, "order": "desc", "orderBy": "1", "otherBucket": False, "missingBucket": False}
    if label:
        params["customLabel"] = label
    return {"id": agg_id, "enabled": True, "type": "terms", "schema": schema, "params": params}


def over_time(field="timestamp"):
    return {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": field, "interval": "auto", "min_doc_count": 1, "extended_bounds": {}}}


def metric(object_id, title, query="", pattern="enterprise-soc-alerts", agg=None, color="#006BB4"):
    params = {"addTooltip": True, "addLegend": False, "type": "metric",
              "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                         "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                         "labels": {"show": True}, "invertColors": False,
                         "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 42}}}
    return vis(object_id, title, "metric", params, [agg or count()], query, pattern)


def pie(object_id, title, field, query="", pattern="enterprise-soc-alerts", size=8):
    params = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
              "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}
    return vis(object_id, title, "pie", params, [count(), terms(field, size)], query, pattern)


def xy(object_id, title, kind, split=None, query="", pattern="enterprise-soc-alerts", time_field="timestamp",
       agg=None, x=None, mode="stacked"):
    value = agg or count()
    aggs = [value, x or over_time(time_field)]
    if split:
        aggs.append(terms(split, 6, schema="group", agg_id="3"))
    params = {"type": kind, "grid": {"categoryLines": False},
              "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                                "style": {}, "scale": {"type": "linear"},
                                "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
              "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                             "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                             "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                             "title": {"text": value["params"].get("customLabel", "Events")}}],
              "seriesParams": [{"show": True, "type": "line" if kind == "line" else "histogram", "mode": mode,
                                "data": {"label": value["params"].get("customLabel", "Count"), "id": "1"},
                                "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "lineWidth": 2,
                                "showCircles": True, "interpolate": "linear"}],
              "addTooltip": True, "addLegend": bool(split), "legendPosition": "right", "times": [],
              "addTimeMarker": False, "labels": {"show": False},
              "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}
    return vis(object_id, title, kind, params, aggs, query, pattern)


def table(object_id, title, fields, query="", pattern="enterprise-soc-alerts", size=10, agg=None):
    aggs = [agg or count()] + [terms(field, size, schema="bucket", agg_id=str(index + 2))
                               for index, field in enumerate(fields)]
    params = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False,
              "totalFunc": "sum", "percentageCol": ""}
    return vis(object_id, title, "table", params, aggs, query, pattern)


def markdown(object_id, title, text):
    return vis(object_id, title, "markdown", {"markdown": text, "fontSize": 13, "openLinksInNewTab": False}, [],
               pattern=None)


def search(object_id, title, query, columns, pattern="enterprise-soc-alerts", sort="timestamp"):
    return {"id": object_id, "type": "search", "references": ref(pattern),
            "attributes": {"title": title, "description": "", "columns": columns, "sort": [[sort, "desc"]] if sort else [],
                           "kibanaSavedObjectMeta": source(query)}}


def board(object_id, title, description, panels, time_from="now-24h"):
    references, layout = [], []
    for index, (item, x, y, w, h) in enumerate(panels, start=1):
        references.append({"name": f"panel_{index}", "id": item["id"], "type": item["type"]})
        layout.append({"version": VERSION, "type": item["type"], "panelRefName": f"panel_{index}",
                       "panelIndex": str(index), "embeddableConfig": {},
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(index)}})
    return {"id": object_id, "type": "dashboard", "references": references,
            "attributes": {"title": title, "description": description, "panelsJSON": json.dumps(layout),
                           "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                           "timeRestore": True, "timeFrom": time_from, "timeTo": "now", "version": 1,
                           "kibanaSavedObjectMeta": source("", pattern=False)}}


def objects(status):
    summary = status["summary"]
    patterns = [{"id": pid, "type": "index-pattern", "references": [],
                 "attributes": {"title": title, **({"timeFieldName": time_field} if time_field else {}), "fields": "[]"}}
                for pid, (title, time_field) in PATTERNS.items()]
    lab = "rule.groups : soc_lab or rule.groups : suricata or rule.groups : soc_ti"
    nav = ("**Enterprise SOC lab dashboards** · [Overview](#/view/soc-overview) · [Endpoints](#/view/soc-endpoints) · "
           "[Windows & AD](#/view/soc-windows-ad) · [Network](#/view/soc-network) · "
           "[Detections & ATT&CK](#/view/soc-detection-eng) · [Incidents](#/view/soc-incidents) · "
           "[Threat intel](#/view/soc-ti) · [Hunting](#/view/soc-hunting) · [Performance](#/view/soc-performance)\n\n"
           "Live lab telemetry. Alerts from the lab's own validation exercises carry run IDs and are labelled "
           "*simulated-exercise* in incident records.")
    v = {
        "nav": markdown("soc-v-nav", "Navigation", nav),
        "alerts": metric("soc-v-alerts", "Alerts", lab),
        "high": metric("soc-v-high", "High and critical alerts (level 10+)", f"({lab}) and rule.level >= 10"),
        "open": metric("soc-v-open-cases", "Open cases", "not status : closed", "soc-pattern-cases"),
        "verified": markdown("soc-v-verified", "Detection validation",
                             f"### {summary['native_verified']} / {summary['detections']} detections verified natively\n\n"
                             f"{summary['failed']} failed · {summary['untested']} untested\n\n"
                             "Pass criteria include an attributable positive and a received negative control. "
                             f"Campaign runs: {', '.join(summary['runs'])}."),
        "volume": xy("soc-v-volume", "Alert volume by severity level", "histogram", "rule.level", lab),
        "top-rules": table("soc-v-top-rules", "Top detection rules", ["rule.id"], f"({lab}) and rule.level >= 7"),
        "tactics": pie("soc-v-tactics", "Alerts by ATT&CK tactic", "rule.mitre.tactic", lab),
        "latest": search("soc-v-latest", "Latest high-severity alerts", f"({lab}) and rule.level >= 10",
                         ["agent.name", "rule.id", "rule.level"]),
        "agents": pie("soc-v-agents", "Alerts by endpoint", "agent.name", lab),
        "agent-time": xy("soc-v-agent-time", "Events over time by endpoint", "histogram", "agent.name"),
        "channels": pie("soc-v-channels", "Windows event channels", "data.win.system.channel", "data.win.system.channel : *", size=10),
        "disk": xy("soc-v-disk", "Host disk free (GB)", "line", None, "kind : health",
                   "soc-pattern-metrics", agg=metric_agg("min", "disk_free_gb", "Disk free GB"), mode="normal"),
        "memory": xy("soc-v-memory", "Host memory available (GB)", "line", None, "kind : health", "soc-pattern-metrics",
                     agg=metric_agg("min", "memory_available_gb", "Memory available GB"), mode="normal"),
        "health": table("soc-v-health", "Health checks that are not OK", ["data.soc_health.check", "data.soc_health.status"],
                        "rule.id : 100931 or rule.id : 100932"),
        "health-summary": xy("soc-v-health-summary", "Health check results per run", "histogram", None,
                             "kind : health", "soc-pattern-metrics", agg=metric_agg("max", "checks_ok", "Checks OK"),
                             mode="normal"),
        "ad-time": xy("soc-v-ad-time", "Active Directory detections over time", "histogram", "rule.description",
                      "rule.groups : soc_ad"),
        "ad-table": table("soc-v-ad-table", "AD detections by target", ["rule.description", "data.win.eventdata.targetUserName"],
                          "rule.groups : soc_ad"),
        "sysmon": pie("soc-v-sysmon", "Sysmon event IDs", "data.win.system.eventID",
                      'data.win.system.channel : "Microsoft-Windows-Sysmon/Operational"', size=10),
        "win-detections": table("soc-v-win-detections", "Windows endpoint detections", ["rule.description", "agent.name"],
                                "rule.id : 100122 or rule.id : 100126 or rule.id : 100503 or rule.id : 100504 or "
                                "rule.id : 100505 or rule.id : 100506 or rule.id : 100507 or rule.id : 100508 or "
                                "rule.id : 100509 or rule.id : 100510"),
        "accounts": search("soc-v-accounts", "Account and group changes",
                           "data.win.system.eventID : (4720 or 4722 or 4725 or 4726 or 4738 or 4728 or 4732 or 4756)",
                           ["agent.name", "data.win.system.eventID", "data.win.eventdata.targetUserName",
                            "data.win.eventdata.subjectUserName", "rule.description"]),
        "net-alerts": xy("soc-v-net-alerts", "Bridge sensor alerts by signature", "histogram", "data.alert.signature",
                         "rule.groups : soc_network and data.alert.signature : *"),
        "dns": table("soc-v-dns", "DNS queries seen on the bridge", ["data.dns.rrname", "data.src_ip"], "rule.id : 100720"),
        "flows": table("soc-v-flows", "Flows between lab hosts", ["data.dest_port", "data.app_proto"], "rule.id : 100722"),
        "protocols": pie("soc-v-protocols", "Application protocols on the bridge", "data.app_proto", "rule.id : 100722"),
        "smb": table("soc-v-smb", "SMB tree connects", ["data.smb.share", "data.smb.status"],
                     "rule.id : 100723"),
        "sensor": xy("soc-v-sensor", "Sensor statistics reports", "histogram", None, "rule.id : 100725", mode="normal"),
        "det-platform": pie("soc-v-det-platform", "Detections by platform", "platform.keyword", "", "soc-pattern-detections"),
        "det-state": pie("soc-v-det-state", "Validation state", "state.keyword", "", "soc-pattern-detections"),
        "det-tactic": table("soc-v-det-tactic", "ATT&CK techniques with native evidence", ["mitre.keyword", "id.keyword"],
                            'state.keyword : "native-verified"', "soc-pattern-detections", size=40),
        "det-table": search("soc-v-det-table", "Detection catalog and latest result", "",
                            ["id", "title", "platform", "severity", "rule", "state", "run"], "soc-pattern-detections",
                            sort=None),
        "case-status": pie("soc-v-case-status", "Cases by status", "status", "", "soc-pattern-cases"),
        "case-priority": pie("soc-v-case-priority", "Cases by priority", "priority", "", "soc-pattern-cases"),
        "case-label": pie("soc-v-case-label", "Native versus simulated cases", "label", "", "soc-pattern-cases"),
        "case-table": search("soc-v-case-table", "Cases", "",
                             ["case_id", "priority", "status", "assignee", "title", "label", "alert_count"],
                             "soc-pattern-cases", sort="created"),
        "mttr": metric("soc-v-mttr", "Mean time to respond (s), closed cases", "status : closed", "soc-pattern-cases",
                       agg=metric_agg("avg", "mttr_seconds", "MTTR seconds")),
        "actions": search("soc-v-actions", "Response actions and approvals", "",
                          ["request_id", "case_id", "action", "target", "status", "requested_by", "approved_by"],
                          "soc-pattern-actions", sort="requested_at"),
        "audit": search("soc-v-audit", "Audit trail (hash-chained)", "", ["seq", "actor", "operation", "object", "hash"],
                        "soc-pattern-audit", sort="time"),
        "ti-count": metric("soc-v-ti-count", "Active indicators", "", "soc-pattern-ti"),
        "ti-type": pie("soc-v-ti-type", "Indicators by type", "type.keyword", "", "soc-pattern-ti"),
        "ti-source": pie("soc-v-ti-source", "Indicators by source", "sources.source.keyword", "", "soc-pattern-ti"),
        "ti-matches": xy("soc-v-ti-matches", "Intelligence matches over time", "histogram", "rule.description",
                         "rule.groups : soc_ti_match"),
        "ti-enrich": search("soc-v-ti-enrich", "Enrichment results", "rule.groups : soc_ti_enrichment",
                            ["data.soc_ti_enrichment.indicator", "data.soc_ti_enrichment.type",
                             "data.soc_ti_enrichment.confidence", "data.soc_ti_enrichment.sources",
                             "data.soc_ti_enrichment.expires"]),
        "hunts": search("soc-v-hunts", "Hunt runs", "", ["hunt", "title", "matched_alerts", "findings_explained_exercise",
                                                         "findings_confirmed", "findings_hypothesis"], "soc-pattern-hunts"),
        "hunt-bars": xy("soc-v-hunt-bars", "Maximum matched alerts by hunt", "histogram", None, "",
                        "soc-pattern-hunts", agg=metric_agg("max", "matched_alerts", "Matched alerts"),
                        x=terms("hunt.keyword", 10, agg_id="2"), mode="normal"),
        "perf-latency": xy("soc-v-perf-latency", "End-to-end latency p95 (s) by load stage", "histogram", None,
                           "kind : perf", "soc-pattern-metrics", agg=metric_agg("max", "e2e_p95", "p95 seconds"),
                           x=terms("stage", 10, agg_id="2"), mode="normal"),
        "perf-complete": xy("soc-v-perf-complete", "Delivery completeness (%) by load stage", "histogram", None,
                            "kind : perf", "soc-pattern-metrics", agg=metric_agg("min", "completeness_pct", "Completeness %"),
                            x=terms("stage", 10, agg_id="2"), mode="normal"),
        "perf-cpu": xy("soc-v-perf-cpu", "Load per CPU (health runs)", "line", None, "kind : health",
                       "soc-pattern-metrics", agg=metric_agg("max", "load_per_cpu", "Load per CPU"), mode="normal"),
        "perf-alerts": xy("soc-v-perf-alerts", "Alerts in the last 30 minutes (health runs)", "line", None, "kind : health",
                          "soc-pattern-metrics", agg=metric_agg("max", "alerts_last_30m", "Alerts (30 min)"), mode="normal"),
    }
    boards = [
        board("soc-overview", "SOC Overview", "Enterprise SOC lab operations overview",
              [(v["nav"], 0, 0, 48, 5), (v["alerts"], 0, 5, 12, 8), (v["high"], 12, 5, 12, 8), (v["open"], 24, 5, 12, 8),
               (v["verified"], 36, 5, 12, 8), (v["volume"], 0, 13, 32, 13), (v["tactics"], 32, 13, 16, 13),
               (v["top-rules"], 0, 26, 24, 14), (v["agents"], 24, 26, 24, 14), (v["latest"], 0, 40, 48, 14)]),
        board("soc-endpoints", "SOC Endpoints and Telemetry Health", "Endpoint coverage, channels and host health",
              [(v["nav"], 0, 0, 48, 5), (v["agent-time"], 0, 5, 32, 13), (v["channels"], 32, 5, 16, 13),
               (v["disk"], 0, 18, 16, 12), (v["memory"], 16, 18, 16, 12), (v["health-summary"], 32, 18, 16, 12),
               (v["health"], 0, 30, 48, 10)]),
        board("soc-windows-ad", "SOC Windows and Active Directory", "Native Windows, Sysmon and LAB-DC01 telemetry",
              [(v["nav"], 0, 0, 48, 5), (v["ad-time"], 0, 5, 32, 13), (v["sysmon"], 32, 5, 16, 13),
               (v["ad-table"], 0, 18, 24, 14), (v["win-detections"], 24, 18, 24, 14), (v["accounts"], 0, 32, 48, 14)]),
        board("soc-network", "SOC Network Monitoring", "Passive Suricata sensor on the identity-lab bridge",
              [(v["nav"], 0, 0, 48, 5), (v["net-alerts"], 0, 5, 32, 13), (v["protocols"], 32, 5, 16, 13),
               (v["dns"], 0, 18, 24, 14), (v["flows"], 24, 18, 24, 14), (v["smb"], 0, 32, 24, 12), (v["sensor"], 24, 32, 24, 12)]),
        board("soc-detection-eng", "SOC Detection Engineering and ATT&CK", "Catalog, validation state and technique evidence",
              [(v["nav"], 0, 0, 48, 5), (v["verified"], 0, 5, 16, 12), (v["det-state"], 16, 5, 16, 12),
               (v["det-platform"], 32, 5, 16, 12), (v["det-tactic"], 0, 17, 18, 22), (v["det-table"], 18, 17, 30, 22)],
              time_from="now-30d"),
        board("soc-incidents", "SOC Incident Management", "Cases, approvals, response and audit trail",
              [(v["nav"], 0, 0, 48, 5), (v["case-status"], 0, 5, 12, 12), (v["case-priority"], 12, 5, 12, 12),
               (v["case-label"], 24, 5, 12, 12), (v["mttr"], 36, 5, 12, 12), (v["case-table"], 0, 17, 48, 14),
               (v["actions"], 0, 31, 24, 14), (v["audit"], 24, 31, 24, 14)], time_from="now-7d"),
        board("soc-ti", "SOC Threat Intelligence", "Local indicator set, matches and enrichment",
              [(v["nav"], 0, 0, 48, 5), (v["ti-count"], 0, 5, 12, 12), (v["ti-type"], 12, 5, 18, 12),
               (v["ti-source"], 30, 5, 18, 12), (v["ti-matches"], 0, 17, 48, 12), (v["ti-enrich"], 0, 29, 48, 14)],
              time_from="now-7d"),
        board("soc-hunting", "SOC Threat Hunting", "Reproducible hunts and their classified findings",
              [(v["nav"], 0, 0, 48, 5), (v["hunt-bars"], 0, 5, 48, 13), (v["hunts"], 0, 18, 48, 16)], time_from="now-7d"),
        board("soc-performance", "SOC Performance and Resources", "Measured load stages and host health",
              [(v["nav"], 0, 0, 48, 5), (v["perf-latency"], 0, 5, 24, 13), (v["perf-complete"], 24, 5, 24, 13),
               (v["perf-cpu"], 0, 18, 24, 12), (v["perf-alerts"], 24, 18, 24, 12)], time_from="now-7d"),
    ]
    return patterns + list(v.values()) + boards


def publish():
    """Index detection status, active indicators and load-test measurements for the dashboards."""
    status = json.loads((ROOT / "docs/evidence/detections-status.json").read_text())
    for index in ("soc-detections", "soc-ti-indicators"):
        try:
            health.indexer(f"/{index}", method="DELETE", timeout=30)
        except RuntimeError:
            pass
    lines = []
    for row in status["detections"]:
        positives = row["positive_alerts"] or 0
        lines += [json.dumps({"index": {"_index": "soc-detections", "_id": row["id"]}}),
                  json.dumps({**row, "positive_alerts": len(positives) if isinstance(positives, list) else positives})]
    indicators = json.loads((ROOT / "restricted/ti/indicators.json").read_text())["indicators"]
    for item in indicators:
        if item["active"]:
            # Indicator values stay out of the dashboard index; type, source and scores are enough.
            lines += [json.dumps({"index": {"_index": "soc-ti-indicators"}}),
                      json.dumps({"type": item["type"], "confidence": item["confidence"], "expires": item["expires"],
                                  "sources": [{"source": s["source"]} for s in item["sources"]],
                                  "lab_validation": item["sources"][0]["source"] == "lab-validation"})]
    perf = sorted((ROOT / "local-results").glob("perf-stages-*.json"),
                  key=lambda path: (path.stat().st_mtime_ns, path.name))
    if perf:
        report = json.loads(perf[-1].read_text())
        for stage in report["stages"]:
            e2e = stage["latency_seconds"]["end_to_end"] or {}
            lines += [json.dumps({"index": {"_index": "soc-metrics"}}),
                      json.dumps({"timestamp": health_time(), "kind": "perf", "run": report["run"],
                                  "stage": stage["stage"], "target_eps": stage["target_eps"],
                                  "completeness_pct": stage["completeness_pct"], "e2e_p50": e2e.get("p50"),
                                  "e2e_p95": e2e.get("p95"), "e2e_p99": e2e.get("p99")})]
    result = health.indexer("/_bulk?refresh=true", method="POST", body="\n".join(lines) + "\n",
                            content_type="application/x-ndjson", timeout=120)
    return {"documents": len(lines) // 2, "errors": result["errors"]}


def health_time():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


SHOTS = [("soc-overview", "01-soc-overview"), ("soc-endpoints", "02-endpoints-telemetry"),
         ("soc-windows-ad", "04-windows-active-directory"), ("soc-network", "05-network-monitoring"),
         ("soc-detection-eng", "06-detection-coverage-attack"), ("soc-incidents", "07-incident-management"),
         ("soc-ti", "09-threat-intelligence"), ("soc-hunting", "10-threat-hunting"),
         ("soc-performance", "11-performance-resources")]


def import_and_capture(output, headed, chromium):
    status = json.loads((ROOT / "docs/evidence/detections-status.json").read_text())
    data = legacy.export(objects(status))
    from playwright.sync_api import sync_playwright
    health.dashboard_tls()
    pin = legacy.dashboard_key_pin()
    env = health.config()
    for variable in ("DEBUG", "PWDEBUG", "SSLKEYLOGFILE"):
        os.environ.pop(variable, None)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=chromium, chromium_sandbox=True, headless=not headed,
                                             args=["--no-proxy-server", f"--ignore-certificate-errors-spki-list={pin}"])
        context = browser.new_context(viewport={"width": 1920, "height": 1080}, device_scale_factor=1,
                                      timezone_id="UTC", service_workers="block", color_scheme="dark")
        context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(legacy.BASE + "/")
                      else route.abort())
        page = context.new_page()
        page.goto(legacy.BASE + "/app/login", wait_until="domcontentloaded", timeout=30000)
        legacy.login_and_import(page, env, data)
        shots = []
        if output:
            output.mkdir(parents=True, exist_ok=True)
            for dashboard_id, name in SHOTS:
                page.goto(f"{legacy.BASE}/app/dashboards#/view/{dashboard_id}", wait_until="domcontentloaded",
                          timeout=30000)
                page.wait_for_load_state("networkidle", timeout=60000)
                page.wait_for_timeout(6000)
                path = output / f"{name}.png"
                page.screenshot(path=path, full_page=True, animations="disabled")
                shots.append(str(path))
        browser.close()
    return {"objects": len(objects(status)), "screenshots": shots}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("publish", "import"))
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--chromium", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    result = publish() if args.command == "publish" else import_and_capture(args.capture, args.headed, args.chromium)
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"{type(exc).__name__}: {exc}")
