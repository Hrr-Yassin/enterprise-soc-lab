#!/usr/bin/env python3
"""Run the reproducible hunts in hunting/hunts.yml against indexed telemetry.

  hunt.py run [--hours 24] [--index]

Every finding is classified honestly:
  explained-exercise  matches the lab's own exercise markers (a known simulation, not an incident)
  confirmed           observed behaviour that matches the hypothesis and is not an exercise
  hypothesis          an anomaly worth a look that the data alone cannot confirm
Results are written to local-results/hunt-<stamp>.json and, with --index, to the soc-hunts index.
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import re
import sys

import yaml

import health

ROOT = health.ROOT
EXERCISE = re.compile(r"socval|soc-lab|soc_run|SocVal|soc-[0-9a-f]{8}|lab-[0-9a-f]{8}|socnew-|socbad-|socctl-|"
                      r"socusr-|unapproved\.soc\.test|resolver\.soc\.test|approved\.soc\.test|ti-[0-9a-f]{8}|"
                      r"soc_selftest|soc-reachcheck|soc-member|127\.0\.0\.[2-5]")
ADMINS = {"casey.t0", "LAB-DC01$", "SYSTEM", "soc", "root", "hr"}


def get(record, dotted):
    for part in dotted.split("."):
        if not isinstance(record, dict):
            return None
        record = record.get(part)
    return record


def fetch(query, since, size=2000):
    body = {"size": size, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}, query]}}}
    result = health.indexer("/wazuh-alerts-4.x-*/_search", method="POST", payload=body, timeout=60)
    return [hit["_source"] for hit in result["hits"]["hits"]], result["hits"]["total"]["value"]


def classify(alerts, reason_if_not_exercise, confirmed=False):
    exercise = [alert for alert in alerts if EXERCISE.search(json.dumps(alert))]
    other = [alert for alert in alerts if alert not in exercise]
    findings = []
    if exercise:
        findings.append({"classification": "explained-exercise", "count": len(exercise),
                         "detail": "Matches lab exercise markers (run IDs, socval-* fixtures, validation names)",
                         "examples": sorted({alert["rule"]["description"] for alert in exercise})[:5]})
    if other:
        findings.append({"classification": "confirmed" if confirmed else "hypothesis", "count": len(other),
                         "detail": reason_if_not_exercise,
                         "examples": sorted({alert["rule"]["description"] for alert in other})[:5],
                         "alert_refs": [alert["id"] for alert in other if alert.get("id")][:5]})
    return findings


def analyse(hunt, alerts, since):
    identifier = hunt["id"]
    groups = Counter(tuple(str(get(alert, field) or "-") for field in hunt["group_by"]) for alert in alerts)
    context = [{"key": list(key), "events": count} for key, count in groups.most_common(8)]
    if identifier == "H01":
        failures = defaultdict(list)
        sequences = []
        for alert in sorted(alerts, key=lambda item: item["timestamp"]):
            account = (get(alert, "data.win.eventdata.targetUserName") or get(alert, "data.srcuser")
                       or get(alert, "data.dstuser"))
            agent = get(alert, "agent.name")
            if not agent or not account or account == "-":
                continue
            key = (agent, account.casefold())
            event = str(get(alert, "data.win.system.eventID"))
            groups = alert["rule"].get("groups", [])
            if event == "4625" or "authentication_failed" in groups:
                failures[key].append(alert)
            elif event == "4624" or "authentication_success" in groups:
                if len(failures.pop(key, [])) >= 3:
                    sequences.append(alert)
        findings = classify(sequences, "Success after three or more failures for the same account", confirmed=True)
        if not sequences:
            findings.append({"classification": "confirmed", "count": 0,
                             "detail": "No matching same-agent sequence in the analyzed alerts"})
        return findings, context
    if identifier == "H02":
        unusual = [alert for alert in alerts if (get(alert, "data.win.eventdata.subjectUserName") or "").rstrip()
                   not in ADMINS and get(alert, "data.win.system.eventID") in {"4728", "4732", "4756"}]
        findings = classify(unusual or alerts, "Privileged group change by an account outside the administrator set"
                            if unusual else "Special-privilege logons by expected administrators only")
        return findings, context
    if identifier == "H09":
        now = datetime.now(timezone.utc)
        last = {}
        for alert in alerts:
            agent = alert["agent"]["name"]
            last[agent] = max(last.get(agent, ""), alert["timestamp"])
        findings = []
        for agent in ("soc-linux", "lab-dc01", "lab-ws01", "wazuh.manager"):
            seen = last.get(agent)
            age = (now - datetime.fromisoformat(seen.replace("+0000", "+00:00"))).total_seconds() if seen else None
            status = "confirmed" if age is not None and age < 3600 else "hypothesis"
            findings.append({"classification": status, "count": 1, "agent": agent,
                             "detail": f"last alert {round(age)} s ago" if age is not None
                             else "no alert in the window: check agent status and channel subscriptions"})
        channels = Counter(get(alert, "data.win.system.channel") for alert in alerts if get(alert, "data.win.system.channel"))
        context = [{"key": [channel], "events": count} for channel, count in channels.most_common(10)]
        return findings, context
    reasons = {
        "H03": "Process from a user-writable path, encoded PowerShell or LOLBin outside exercises",
        "H04": "Service or transient unit not explained by exercises",
        "H05": "DNS to a disallowed namespace, an intelligence-listed name or a non-approved resolver",
        "H06": "Network policy violation between lab hosts outside exercises",
        "H07": "File integrity change outside exercises (compare with change records)",
        "H08": "Security-relevant account change outside exercises",
        "H10": "Application authorization anomaly outside exercises",
    }
    interesting = alerts
    if identifier == "H07":
        # Agent-internal and package-manager churn is expected; focus on non-exercise changes.
        interesting = [alert for alert in alerts if not str(get(alert, "syscheck.path") or "").startswith("/var/ossec")]
    if identifier == "H10":
        interesting = [alert for alert in alerts if get(alert, "data.app.decision") == "deny"]
    return classify(interesting, reasons[identifier]), context


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("run",))
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--index", action="store_true")
    args = parser.parse_args()
    hunts = yaml.safe_load((ROOT / "hunting/hunts.yml").read_text())["hunts"]
    since = (datetime.now(timezone.utc) - timedelta(hours=args.hours)).isoformat()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = {"stamp": stamp, "window_hours": args.hours, "hunts": []}
    for hunt in hunts:
        alerts, total = fetch(hunt["query"], since)
        findings, context = analyse(hunt, alerts, since)
        row = {"id": hunt["id"], "title": hunt["title"], "hypothesis": hunt["hypothesis"], "data": hunt["data"],
               "matched_alerts": total, "analyzed_alerts": len(alerts), "truncated": total > len(alerts),
               "findings": findings, "top_context": context}
        report["hunts"].append(row)
        summary = ", ".join(f'{item["classification"]}={item["count"]}' for item in findings)
        print(f'{hunt["id"]} {hunt["title"]:<46} {total:>6} alerts  {summary}')
        if args.index:
            finding_counts = Counter()
            for item in findings:
                finding_counts[item["classification"].replace("-", "_")] += item["count"]
            health.indexer("/soc-hunts/_doc", method="POST", timeout=20, payload={
                "timestamp": datetime.now(timezone.utc).isoformat(), "stamp": stamp, "hunt": hunt["id"],
                "title": hunt["title"], "matched_alerts": total, "analyzed_alerts": len(alerts),
                "truncated": row["truncated"], **{f"findings_{kind}": count for kind, count in finding_counts.items()}})
    output = ROOT / "local-results" / f"hunt-{stamp}.json"
    output.write_text(json.dumps(report, indent=1, default=str) + "\n")
    print(f"Report: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
