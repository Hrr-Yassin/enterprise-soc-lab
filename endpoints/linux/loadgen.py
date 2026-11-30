#!/usr/bin/env python3
"""Write a bounded, rate-controlled stream of labelled JSON events for SOC load testing."""
import json
import sys
import time

run, stage, rate, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
if not (len(run) == 8 and 0 < rate <= 1000 and 0 < seconds <= 300):
    raise SystemExit("run must be 8 characters, rate 1-1000 EPS and duration up to 300 s")
total = int(rate * seconds)
start = time.time()
with open("/var/log/soc-lab/load.jsonl", "a", buffering=1) as stream:
    for seq in range(total):
        target = start + seq / rate
        delay = target - time.time()
        if delay > 0:
            time.sleep(delay)
        stream.write(json.dumps({"soc_load": {"run": run, "stage": stage, "seq": seq, "sent": time.time()}},
                                separators=(",", ":")) + "\n")
print(json.dumps({"run": run, "stage": stage, "sent": total, "seconds": round(time.time() - start, 3)}))
