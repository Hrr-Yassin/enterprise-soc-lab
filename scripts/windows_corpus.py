#!/usr/bin/env python3
"""Build faithful Windows replay corpora from native campaign evidence.

  windows_corpus.py build RUN [RUN ...]

Wazuh agents ship eventchannel events as the original event XML plus the rendered message, and
the manager converts them. Archives keep only the converted JSON, which Logtest cannot replay.
This tool finds each Windows and AD detection's positive and control records in the private campaign
archives, asks the originating agent for their original XML through the allowlisted exercise action
(CAPTURE), and writes private candidates in the agent wire format for isolated native replay.
"""

import argparse
import base64
from collections import defaultdict
import json
import os
from pathlib import Path
import sys
import time

import detections as dac
import health

ROOT = health.ROOT


def archive(run):
    path = ROOT / "local-results" / f"campaign-{run}" / "manager-archives.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def request_capture(agent_id, run, items):
    for start in range(0, len(items), 20):
        chunk = items[start:start + 20]
        health.api(f"/active-response?agents_list={agent_id}", method="PUT",
                   payload={"command": "!soc-exercise.cmd", "arguments": [run, "capture", *chunk]})
        time.sleep(4)


def collect(run, wanted, deadline=180):
    found = {}
    expires = time.monotonic() + deadline
    while time.monotonic() < expires and len(found) < len(wanted):
        time.sleep(6)
        for event in archive_tail():
            record = ((event.get("data") or {}).get("soc_exercise") or {})
            if record.get("scenario") != "CAPTURE" or record.get("run") != run:
                continue
            details = record["details"]
            key = (event["agent"]["id"], details["channel"], str(details["record"]))
            if key in wanted:
                found[key] = (base64.b64decode(details["xml_b64"]).decode(),
                              base64.b64decode(details["message_b64"]).decode() if details["message_b64"] else "")
    return found


def archive_tail():
    import subprocess
    output = subprocess.run([health.PODMAN, "exec", health.MANAGER, "tail", "-n", "20000",
                             "/var/ossec/logs/archives/archives.json"], capture_output=True, text=True, timeout=60).stdout
    for line in output.splitlines():
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def build(runs):
    output = ROOT / "restricted/replay-candidates"
    output.mkdir(parents=True, mode=0o700, exist_ok=True)
    items = [item for item in dac.load() if item["platform"] in {"windows", "ad"}
             and item["validation"].get("replay") != "not-applicable"]
    plan = {}
    for run in runs:
        events = archive(run)
        for item in items:
            for phase in ("positive", "control"):
                matched = [event for event in events if event.get("data", {}).get("win") and
                           dac.matches(event, item["validation"]["evidence"][phase], run)]
                if matched:
                    plan.setdefault((item["id"], phase), (run, matched))
    wanted = defaultdict(set)
    for (_, _), (run, matched) in plan.items():
        for event in matched:
            system = event["data"]["win"]["system"]
            wanted[(run, event["agent"]["id"])].add((event["agent"]["id"], system["channel"], str(system["eventRecordID"])))
    captured = {}
    for (run, agent_id), keys in wanted.items():
        request_capture(agent_id, run, sorted(f"{channel}#{record}" for _, channel, record in keys))
        captured.update(collect(run, keys))
    written = {}
    for item in items:
        cases = []
        for phase in ("positive", "control"):
            if (item["id"], phase) not in plan:
                continue
            run, matched = plan[(item["id"], phase)]
            events = []
            for event in sorted(matched, key=lambda e: (e["data"]["win"]["system"]["channel"],
                                                         int(e["data"]["win"]["system"]["eventRecordID"]))):
                system = event["data"]["win"]["system"]
                key = (event["agent"]["id"], system["channel"], str(system["eventRecordID"]))
                if key not in captured:
                    events.clear()
                    break
                xml, message = captured[key]
                wire = json.dumps({"Message": message, "Event": xml}, ensure_ascii=False)
                events.append({"event": dac.sanitize(wire), "location": "EventChannel", "log_format": "eventchannel"})
            if events:
                cases.append({"name": f"{phase} native xml {run}", "phase": phase, "origin": f"native-xml:{run}",
                              "events": events})
        if {case["phase"] for case in cases} == {"positive", "control"}:
            path = output / f"{item['id']}.json"
            path.write_text(json.dumps({"detection": item["id"], "cases": cases}, indent=1, ensure_ascii=False) + "\n")
            written[item["id"]] = sum(len(case["events"]) for case in cases)
        else:
            written[item["id"]] = "incomplete: " + ",".join(case["phase"] for case in cases)
    return written


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("build",))
    parser.add_argument("runs", nargs="+")
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(build(args.runs), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
