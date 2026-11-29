#!/usr/bin/env python3
"""Replay labeled lab-bridge traffic through the pinned Suricata build without privileges.

The test runs in a disposable container with its own network namespace. The
lab addresses are assigned to that namespace's loopback, so the real sensor
configuration and signatures see the same addresses and ports as the bridge.
SMB share access (NET-06) needs a real Windows client and is verified natively.
"""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensor"))
import render_config  # noqa: E402

IMAGE = (ROOT / "sensor/image.txt").read_text().strip()
ENGINE = os.environ.get("SOC_CONTAINER_ENGINE", "podman")
EXPECTED = {"NET-01": 9900201, "NET-02": 9900202, "NET-03": 9900203, "NET-04": 9900204,
            "NET-05": 9900205, "NET-07": 9900207, "NET-08": 9900208}
SWEEP_SOURCES = {"positive": "192.0.2.22", "control": "192.0.2.21"}
SCRIPT = r"""
set -eu
cp -a /etc/suricata.dist/. /etc/suricata/
for host in 1 10 20 21 22; do ip addr add "192.0.2.$host/32" dev lo; done
ip link set lo up
mkdir -p /var/run/suricata /work/log
suricata -c /work/suricata.yaml --pcap=lo -l /work/log --runmode single -k none \
  >/work/log/console.txt 2>&1 &
sensor=$!
attempt=0
until grep -q "Engine started" /work/log/suricata.log 2>/dev/null; do
  attempt=$((attempt + 1)); [ "$attempt" -lt 120 ] || { cat /work/log/console.txt; exit 3; }
  sleep 0.5
done
python3 -I /work/traffic.py "$RUN" > /work/cases.jsonl
sleep 4
kill -INT "$sensor"
wait "$sensor" || true
"""


def dist_config():
    return subprocess.run([ENGINE, "run", "--rm", "--network", "none", "--entrypoint", "cat", IMAGE,
                           "/etc/suricata.dist/suricata.yaml"], check=True, capture_output=True,
                          text=True, timeout=120).stdout


def evaluate(cases, alerts):
    results = []
    for case in cases:
        sid = EXPECTED[case["case"]]
        def related(alert):
            if alert.get("alert", {}).get("signature_id") != sid:
                return False
            if case["case"] == "NET-07":
                return alert.get("src_ip") == SWEEP_SOURCES[case["phase"]]
            return alert.get("src_port") == case["source_port"]
        matched = [alert for alert in alerts if related(alert)]
        passed = bool(matched) if case["phase"] == "positive" else not matched
        results.append({**case, "signature_id": sid, "alerts": len(matched), "passed": passed})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write the JSON result to this file")
    parser.add_argument("--keep", action="store_true", help="keep the temporary capture directory")
    args = parser.parse_args()
    run = secrets.token_hex(4)
    work = Path(tempfile.mkdtemp(prefix="soc-sensor-test-"))
    try:
        (work / "suricata.yaml").write_text(render_config.render(dist_config(), "lo"))
        shutil.copy(ROOT / "sensor/tests/traffic.py", work / "traffic.py")
        work.chmod(0o777)
        completed = subprocess.run(
            [ENGINE, "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
             "-e", f"RUN={run}", "-v", f"{work}:/work:Z",
             "-v", f"{ROOT / 'sensor/rules'}:/var/lib/soc-sensor/rules:ro,Z",
             "--entrypoint", "sh", IMAGE, "-c", SCRIPT],
            capture_output=True, text=True, timeout=300)
        if completed.returncode:
            raise RuntimeError(f"Sensor container failed ({completed.returncode}): {completed.stdout[-2000:]}"
                               f"{completed.stderr[-2000:]}")
        cases = [json.loads(line) for line in (work / "cases.jsonl").read_text().splitlines()]
        events = [json.loads(line) for line in (work / "log/eve.json").read_text().splitlines() if line]
        alerts = [event for event in events if event.get("event_type") == "alert"]
        results = evaluate(cases, alerts)
        seen = sorted({event.get("event_type") for event in events})
        report = {"run": run, "image": IMAGE, "event_types": seen, "cases": results,
                  "passed": sum(item["passed"] for item in results), "total": len(results)}
        if args.report:
            args.report.write_text(json.dumps(report, indent=2) + "\n")
        for item in results:
            print(f'{item["case"]} {item["phase"]:<8} sid {item["signature_id"]} '
                  f'{"PASS" if item["passed"] else "FAIL"} ({item["alerts"]} alert(s))')
        print(f'{report["passed"]}/{report["total"]} sensor cases passed. EVE types: {", ".join(seen)}')
        return int(report["passed"] != report["total"])
    finally:
        if args.keep:
            print(f"Capture kept in {work}")
        else:
            subprocess.run([ENGINE, "unshare", "rm", "-rf", str(work)], check=False) \
                if ENGINE == "podman" else shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        sys.exit(str(exc))
