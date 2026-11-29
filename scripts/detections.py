#!/usr/bin/env python3
"""Detection-as-Code for the Enterprise SOC lab.

  detections.py validate          static checks on every catalog entry and support rule
  detections.py build [--check]   compile detections/rules.xml (--check fails if it is stale)
  detections.py replay            replay every test corpus through native Wazuh Logtest
  detections.py capture ARCHIVE --run RUN   turn a native run's manager archive into test corpora
  detections.py matrix            write the ATT&CK coverage matrix and Navigator layer

A detection lives in detections/catalog/<platform>/<ID>.yml with its rule XML, metadata,
validation plan and evidence patterns. Corpora live in detections/tests/<ID>.json.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from xml.etree import ElementTree

import yaml

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "detections/catalog"
SUPPORT = ROOT / "detections/support"
TESTS = ROOT / "detections/tests"
OUTPUT = ROOT / "detections/rules.xml"
STOCK = json.loads((ROOT / "detections/stock-rules-4.14.10.json").read_text())["levels"]
ATTACK = json.loads((ROOT / "detections/attack-techniques.json").read_text())
ID = re.compile(r"^(?:L|W|A|N|APP)\d{2}$")
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
LEVELS = {"low": range(3, 7), "medium": range(7, 10), "high": range(10, 13), "critical": range(13, 16)}
REQUIRED = ("id", "title", "version", "status", "platform", "category", "objective", "telemetry",
            "severity", "mitre", "rule", "validation", "false_positives", "response")
STATUSES = {"production", "testing", "experimental", "deprecated"}
METHODS = {"native", "native-sensor"}
REPLAY_EXPECTATIONS = {"positive": "fire", "control": "absent"}
REPLAY_FORMATS = {"eventchannel", "audit", "json", "syslog"}


def load():
    detections = []
    for path in sorted(CATALOG.glob("*/*.yml")):
        item = yaml.safe_load(path.read_text())
        item["_path"] = path.relative_to(ROOT).as_posix()
        detections.append(item)
    return detections


def rules_of(xml):
    return ElementTree.fromstring(f"<group>{xml}</group>").findall("rule")


def support_xml():
    return {path.relative_to(ROOT).as_posix(): path.read_text() for path in sorted(SUPPORT.glob("*.xml"))}


def canonical(rule):
    """Logic fingerprint: everything except identity, wording and classification."""
    clone = ElementTree.fromstring(ElementTree.tostring(rule))
    for name in ("description", "mitre", "group", "options"):
        for node in clone.findall(name):
            clone.remove(node)
    clone.attrib.pop("id", None)
    text = ElementTree.tostring(clone, encoding="unicode")
    return hashlib.sha256(re.sub(r"\s+", " ", text).encode()).hexdigest()


def corpus(identifier):
    path = TESTS / f"{identifier}.json"
    return json.loads(path.read_text()) if path.exists() else None


def corpus_errors(identifier, document):
    if not isinstance(document, dict) or document.get("detection") != identifier:
        return ["corpus detection must match the catalog ID"]
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        return ["corpus must have a non-empty cases list"]
    errors, names, phases = [], set(), set()
    for position, case in enumerate(cases, start=1):
        if not isinstance(case, dict):
            errors.append(f"case {position} must be an object")
            continue
        name, phase = case.get("name"), case.get("phase")
        if not isinstance(name, str) or not name.strip() or name in names:
            errors.append(f"case {position} must have a unique non-empty name")
        else:
            names.add(name)
        if not isinstance(phase, str) or phase not in REPLAY_EXPECTATIONS:
            errors.append(f"case {position} must be positive or control")
        else:
            phases.add(phase)
            expectation = REPLAY_EXPECTATIONS[phase]
            if case.get("expect", expectation) != expectation:
                errors.append(f"case {position} ({phase}) must expect {expectation}")
        events = case.get("events")
        if not isinstance(events, list) or not events:
            errors.append(f"case {position} needs at least one event to verify receipt")
            continue
        for event in events:
            if not isinstance(event, dict) or not all(
                isinstance(event.get(key), str) and event[key].strip()
                for key in ("event", "location", "log_format")
            ) or event["log_format"] not in REPLAY_FORMATS:
                errors.append(f"case {position} contains an invalid event or log format")
                break
    if not REPLAY_EXPECTATIONS.keys() <= phases:
        errors.append("corpus needs at least one positive and one control case")
    return errors


def validate(detections):
    errors, warnings = [], []
    seen_ids, rule_ids, fingerprints = set(), {}, {}

    def register(rule, origin):
        rule_id = rule.get("id")
        if not rule_id or not rule_id.isdigit() or not 100100 <= int(rule_id) <= 100999:
            errors.append(f"{origin}: rule id {rule_id} outside the custom range 100100-100999")
        if rule_id in rule_ids:
            errors.append(f"{origin}: rule id {rule_id} already defined in {rule_ids[rule_id]}")
        rule_ids[rule_id] = origin
        fingerprint = canonical(rule)
        if fingerprint in fingerprints:
            errors.append(f"{origin}: rule {rule_id} duplicates the logic of {fingerprints[fingerprint]}")
        fingerprints[fingerprint] = f"{origin}:{rule_id}"

    for origin, xml in support_xml().items():
        try:
            for rule in rules_of(xml):
                register(rule, origin)
        except ElementTree.ParseError as exc:
            errors.append(f"{origin}: invalid XML ({exc})")
    for item in detections:
        origin = item["_path"]
        missing = [key for key in REQUIRED if key not in item]
        if missing:
            errors.append(f"{origin}: missing {', '.join(missing)}")
            continue
        if not ID.match(item["id"]) or Path(origin).stem != item["id"]:
            errors.append(f"{origin}: id must match the file name and the L/W/A/N/APP pattern")
        if item["id"] in seen_ids:
            errors.append(f"{origin}: duplicate detection id {item['id']}")
        seen_ids.add(item["id"])
        if not SEMVER.match(str(item["version"])):
            errors.append(f"{origin}: version must be semantic (x.y.z)")
        if item["status"] not in STATUSES:
            errors.append(f"{origin}: unknown status {item['status']}")
        rule_meta = item["rule"]
        level = int(rule_meta.get("level", 0))
        if item["severity"] not in LEVELS or level not in LEVELS[item["severity"]]:
            errors.append(f"{origin}: level {level} does not match severity {item['severity']}")
        for technique in item["mitre"]:
            if technique not in ATTACK["techniques"]:
                errors.append(f"{origin}: ATT&CK technique {technique} is not in detections/attack-techniques.json")
        if not item["mitre"] and not item.get("mitre_note"):
            errors.append(f"{origin}: an unmapped detection needs a mitre_note explaining why")
        if "&" in rule_meta["xml"]:
            # Wazuh's XML parser does not decode entities, so &gt; would reach PCRE2 literally.
            errors.append(f"{origin}: rule XML contains '&'; use PCRE2 escapes such as \\x3e or \\x26")
        try:
            rules = rules_of(rule_meta["xml"])
        except ElementTree.ParseError as exc:
            errors.append(f"{origin}: invalid rule XML ({exc})")
            continue
        target = [rule for rule in rules if rule.get("id") == str(rule_meta["id"])]
        if len(target) != 1:
            errors.append(f"{origin}: rule XML must define the target rule {rule_meta['id']} exactly once")
        else:
            if int(target[0].get("level", -1)) != level:
                errors.append(f"{origin}: XML level differs from rule.level")
            xml_mitre = sorted(node.text for node in target[0].iter("id"))
            if xml_mitre != sorted(item["mitre"]):
                errors.append(f"{origin}: XML ATT&CK ids {xml_mitre} differ from metadata {item['mitre']}")
        for rule in rules:
            register(rule, origin)
            for node in rule:
                # Wazuh's default OS_Regex lacks groups, lookarounds and classes such as (?: or [^x].
                if node.tag in {"field", "match", "regex"} and node.get("type") != "pcre2" \
                        and re.search(r"\(\?|\[\^|\{\d", node.text or ""):
                    errors.append(f"{origin}: rule {rule.get('id')} <{node.tag}> needs type=\"pcre2\" for its syntax")
        validation = item["validation"]
        if validation.get("method") not in METHODS:
            errors.append(f"{origin}: validation.method must be one of {sorted(METHODS)}")
        evidence = validation.get("evidence") or {}
        if not evidence.get("positive") or not evidence.get("control"):
            errors.append(f"{origin}: evidence patterns for positive and control are required")
        try:
            tests = corpus(item["id"])
        except (OSError, ValueError) as exc:
            errors.append(f"{origin}: could not read the replay corpus ({type(exc).__name__})")
            continue
        if validation.get("replay") == "not-applicable":
            if not validation.get("replay_note"):
                errors.append(f"{origin}: replay not-applicable requires replay_note")
            if tests is not None:
                errors.append(f"{origin}: replay exemption and corpus are both present")
        elif tests is None:
            (errors if item["status"] == "production" else warnings).append(
                f"{origin}: no test corpus in detections/tests/{item['id']}.json")
        else:
            errors.extend(f"{origin}: {error}" for error in corpus_errors(item["id"], tests))
    known = set(rule_ids) | set(STOCK)
    for item in detections:
        try:
            parsed = rules_of(item["rule"]["xml"]) if "rule" in item else []
        except ElementTree.ParseError:
            continue  # already reported above
        for rule in parsed:
            for tag in ("if_sid", "if_matched_sid"):
                for parent in (rule.findtext(tag) or "").replace(" ", "").split(","):
                    if parent and parent not in known:
                        errors.append(f"{item['_path']}: parent rule {parent} is neither custom nor stock")
    return errors, warnings


def ordered(detections):
    """Emit detections so every custom parent rule precedes the rules that reference it."""
    defined = {rule.get("id"): item["id"] for item in detections for rule in rules_of(item["rule"]["xml"])}
    support = {rule.get("id") for xml in support_xml().values() for rule in rules_of(xml)}
    pending, done, emitted = list(detections), set(support), []
    while pending:
        progress = False
        for item in list(pending):
            own = {rule.get("id") for rule in rules_of(item["rule"]["xml"])}
            parents = {parent for rule in rules_of(item["rule"]["xml"]) for tag in ("if_sid", "if_matched_sid")
                       for parent in (rule.findtext(tag) or "").replace(" ", "").split(",") if parent in defined}
            if parents <= done | own:
                emitted.append(item)
                done |= own
                pending.remove(item)
                progress = True
        if not progress:
            raise ValueError(f"Circular rule dependencies: {[item['id'] for item in pending]}")
    return emitted


def build(detections):
    blocks = []
    for origin, xml in support_xml().items():
        blocks.append(f"  <!-- {origin} -->\n" + "\n".join("  " + line if line else line
                                                            for line in xml.strip().splitlines()))
    for item in ordered(detections):
        header = (f"  <!-- {item['id']} v{item['version']} {item['status']}: {item['title']} "
                  f"({item['_path']}) -->")
        body = "\n".join("  " + line if line else line for line in item["rule"]["xml"].strip().splitlines())
        blocks.append(header + "\n" + body)
    digest = hashlib.sha256("\n".join(blocks).encode()).hexdigest()[:16]
    return ("<!-- Generated by scripts/detections.py build from detections/catalog and detections/support.\n"
            f"     Do not edit. Source digest {digest}. -->\n<group name=\"soc_lab,\">\n"
            + "\n\n".join(blocks) + "\n</group>\n")


# Logtest runs inside a Wazuh manager container against its analysisd socket.
LOGTEST = r'''
import json, socket, struct, sys
def call(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect("/var/ossec/queue/sockets/logtest")
        data = json.dumps(message).encode()
        s.sendall(struct.pack("<I", len(data)) + data)
        size = struct.unpack("<I", s.recv(4))[0]
        buf = b""
        while len(buf) < size:
            buf += s.recv(size - len(buf))
        return json.loads(buf)
results = []
for case in json.load(sys.stdin):
    token, fired = None, []
    for event in case["events"]:
        params = {"event": event["event"], "log_format": event["log_format"], "location": event["location"]}
        if token:
            params["token"] = token
        reply = call({"version": 1, "origin": {"name": "soc-dac", "module": "api"},
                      "command": "log_processing", "parameters": params})
        data = reply.get("data", {})
        token = data.get("token", token)
        rule = (data.get("output") or {}).get("rule") or {}
        fired.append({"rule": rule.get("id"), "level": rule.get("level"),
                      "decoder": ((data.get("output") or {}).get("decoder") or {}).get("name")})
    if token:
        call({"version": 1, "origin": {"name": "soc-dac", "module": "api"},
              "command": "remove_session", "parameters": {"token": token}})
    results.append({"name": case["name"], "fired": fired})
print(json.dumps(results))
'''


def replay(detections, container, engine):
    cases, index = [], []
    for item in detections:
        tests = corpus(item["id"])
        for case in (tests or {}).get("cases", []):
            cases.append({"name": f"{item['id']}:{case['name']}", "events": case["events"]})
            index.append((item, case))
    completed = subprocess.run([engine, "exec", "-i", container, "/var/ossec/framework/python/bin/python3",
                                "-c", LOGTEST], input=json.dumps(cases), text=True, capture_output=True,
                               timeout=600)
    if completed.returncode:
        raise RuntimeError(f"Logtest replay failed: {completed.stderr[-1500:]}")
    outcome = []
    for (item, case), result in zip(index, json.loads(completed.stdout), strict=True):
        target = str(item["rule"]["id"])
        fired = [entry["rule"] for entry in result["fired"]]
        expected = case.get("expect", "fire" if case["phase"] == "positive" else "absent")
        passed = (target in fired) if expected == "fire" else target not in fired
        outcome.append({"detection": item["id"], "case": case["name"], "phase": case["phase"],
                        "origin": case.get("origin"), "target_rule": target, "fired": result["fired"],
                        "expected": expected, "passed": passed})
    return outcome


def deploy(text, engine="podman", container="enterprise-soc-manager"):
    """Validate and hot-reload compiled rules; restore the previous file if validation fails."""
    target = "/var/ossec/etc/rules/enterprise_soc.xml"
    script = ("set -e; cp -p {t} /tmp/soc-rules.prev; cat > /tmp/soc-rules.new; "
              "install -o root -g wazuh -m 0640 /tmp/soc-rules.new {t}; "
              "if ! /var/ossec/bin/wazuh-analysisd -t >/tmp/soc-rules.test 2>&1; then "
              "install -o root -g wazuh -m 0640 /tmp/soc-rules.prev {t}; tail -5 /tmp/soc-rules.test; exit 3; fi; "
              "rm -f /tmp/soc-rules.new /tmp/soc-rules.prev /tmp/soc-rules.test").format(t=target)
    subprocess.run([engine, "exec", "-i", container, "sh", "-c", script], input=text, text=True, check=True,
                   timeout=180)
    persistent = ROOT / "restricted/wazuh/native/manager/etc/rules/enterprise_soc.xml"
    persistent.write_text(text)
    import health
    return health.api("/manager/analysisd/reload", method="PUT", timeout=60)["message"]


INJECT = r'''
import json, socket, sys, time
cases = json.load(sys.stdin)
queue = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
queue.connect("/var/ossec/queue/sockets/queue")
for index, case in enumerate(cases):
    for event in case["events"]:
        kind = "f" if event["log_format"] == "eventchannel" else "1"
        header = f"{kind}:[{1000 + index}] (dac-{index}) any->{event['location']}:"
        queue.send((header + event["event"]).encode())
        time.sleep(0.02)
    time.sleep(0.2)
print("sent")
'''


def isolated_replay(detections, engine, image, *, only=None, keep=False):
    """Replay every corpus into a disposable, network-less manager through the real analysisd queue.

    Logtest cannot reach analysisd's Windows eventchannel decoder. Injecting each event with its
    original queue type exercises the same decoder and rule tree as live ingestion. Each case gets
    its own synthetic agent, and Wazuh correlates frequency rules per agent, so cases stay isolated.
    """
    import shutil, secrets, tempfile, time
    import init_stack
    cases, index = [], []
    for item in detections:
        if only and item["id"] not in only:
            continue
        for case in (corpus(item["id"]) or {}).get("cases", []):
            cases.append({"name": f"{item['id']}:{case['name']}", "events": case["events"]})
            index.append((item, case))
    stage = Path(tempfile.mkdtemp(prefix="soc-dac-replay-"))
    name = f"soc-dac-replay-{secrets.token_hex(3)}"
    try:
        (stage / "etc/rules").mkdir(parents=True)
        (stage / "etc/lists").mkdir()
        # Use the same inert lists on a live lab host and in CI. Production intelligence
        # can supersede other rules and must not influence a reproducible corpus verdict.
        lists = ("soc-ti-domain", "soc-ti-ipv4", "soc-ti-sha256")
        for name_ in lists:
            (stage / "etc/lists" / name_).write_text('"soc-ti-empty.invalid":0|sentinel|2000-01-01\n')
        base = init_stack.manager_config(init_stack.SOURCE / "wazuh_cluster/wazuh_manager.conf")
        anchor = "    <list>etc/lists/malicious-ioc/malware-hashes</list>\n"
        block = "".join(f"    <list>etc/lists/{name_}</list>\n" for name_ in lists)
        (stage / "etc/ossec.conf").write_text(init_stack.replace_once(base, anchor, anchor + block))
        (stage / "etc/rules/enterprise_soc.xml").write_text(build(detections))
        stage.chmod(0o755)
        for path in stage.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        subprocess.run([engine, "run", "-d", "--name", name, "--network", "none", "--memory", "2g",
                        "-v", f"{stage}:/wazuh-config-mount:ro,Z", image], check=True, capture_output=True, timeout=300)
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            probe = subprocess.run([engine, "exec", name, "sh", "-c",
                                    "test -S /var/ossec/queue/sockets/queue && grep -q 'Total rules enabled' "
                                    "/var/ossec/logs/ossec.log"], capture_output=True)
            if probe.returncode == 0:
                break
            time.sleep(3)
        else:
            raise RuntimeError("The isolated manager did not start analysisd")
        subprocess.run([engine, "exec", "-i", name, "/var/ossec/framework/python/bin/python3", "-c", INJECT],
                       input=json.dumps(cases), text=True, check=True, capture_output=True, timeout=300)
        time.sleep(8)
        raw, archives = [
            subprocess.run([engine, "exec", name, "sh", "-c", 'if test -f "$1"; then cat "$1"; fi', "sh", path],
                           capture_output=True, text=True, check=True, timeout=60).stdout
            for path in ("/var/ossec/logs/alerts/alerts.json", "/var/ossec/logs/archives/archives.json")
        ]
        warnings = subprocess.run([engine, "exec", name, "grep", "-E", "(7616|7617|7619|7620|5107|1220).*1[0-9]{5}",
                                   "/var/ossec/logs/ossec.log"], capture_output=True, text=True).stdout
    finally:
        if not keep:
            subprocess.run([engine, "rm", "-f", name], capture_output=True, timeout=120)
            subprocess.run([engine, "unshare", "rm", "-rf", str(stage)], capture_output=True) \
                if engine == "podman" else None
            shutil.rmtree(stage, ignore_errors=True)
    if warnings.strip():
        print("Custom rule warnings in the isolated manager:\n" + warnings.strip())
    return replay_verdicts(index, raw, archives)


def replay_verdicts(index, raw, archives):
    fired = {}
    for line in raw.splitlines():
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        agent = (alert.get("agent") or {}).get("name", "")
        if agent.startswith("dac-") and agent[4:].isdigit():
            fired.setdefault(int(agent[4:]), []).append(str(alert["rule"]["id"]))
    receipts = {}
    for line in archives.splitlines():
        try:
            archived = json.loads(line)
        except json.JSONDecodeError:
            continue
        agent = (archived.get("agent") or {}).get("name", "")
        if agent.startswith("dac-") and agent[4:].isdigit():
            position = int(agent[4:])
            receipts[position] = receipts.get(position, 0) + 1
    outcome = []
    for position, (item, case) in enumerate(index):
        target = str(item["rule"]["id"])
        rules = fired.get(position, [])
        expected = case.get("expect", "fire" if case["phase"] == "positive" else "absent")
        expected_events = len(case["events"])
        received = receipts.get(position, 0)
        rule_matches = target in rules if expected == "fire" else target not in rules
        outcome.append({"detection": item["id"], "case": case["name"], "phase": case["phase"],
                        "origin": case.get("origin"), "target_rule": target,
                        "fired": [{"rule": rule} for rule in rules] or [{"rule": None}],
                        "expected_events": expected_events, "received_events": received,
                        "expected": expected, "passed": received == expected_events > 0 and rule_matches})
    return outcome


def substitute(pattern, run):
    return pattern.replace("{runhex}", run.encode().hex().upper()).replace("{run}", run)


def field(record, dotted):
    value = record
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value if isinstance(value, str) else json.dumps(value) if value is not None else None


def matches(record, patterns, run):
    return all((value := field(record, key)) is not None and re.search(substitute(pattern, run), value)
               for key, pattern in patterns.items())


FORMATS = {"EventChannel": "eventchannel", "/var/log/audit/audit.log": "audit"}


def log_format(record):
    location = record.get("location", "")
    if location in FORMATS:
        return FORMATS[location]
    return "json" if location.endswith((".jsonl", ".json")) or record.get("decoder", {}).get("name") == "json" \
        else "syslog"


def sanitize(text):
    # Lab domain SIDs are random but identify the lab forest. Normalize them before publication.
    return re.sub(r"S-1-5-21-\d+-\d+-\d+", "S-1-5-21-1000000001-1000000002-1000000003", text)


def capture(detections, archive, run, selected):
    records = []
    for line in Path(archive).read_text().splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    written = {}
    for item in detections:
        if selected and item["id"] not in selected:
            continue
        evidence = item["validation"]["evidence"]
        cases = []
        for phase in ("positive", "control"):
            found = [record for record in records if record.get("full_log") and matches(record, evidence[phase], run)]
            if not found:
                continue
            events = [{"event": sanitize(record["full_log"]), "location": record["location"],
                       "log_format": log_format(record)} for record in found]
            cases.append({"name": f"{phase} native capture {run}", "phase": phase, "origin": f"native:{run}",
                          "events": events})
        if {case["phase"] for case in cases} == {"positive", "control"}:
            path = TESTS / f"{item['id']}.json"
            existing = json.loads(path.read_text())["cases"] if path.exists() else []
            keep = [case for case in existing if not case.get("origin", "").startswith("native:")]
            path.write_text(json.dumps({"detection": item["id"], "cases": cases + keep}, indent=1) + "\n")
            written[item["id"]] = sum(len(case["events"]) for case in cases)
    return written


def matrix(detections, results=None):
    """Return ATT&CK coverage rows, honest about native, replay-only and untested states."""
    status = {}
    for row in (results or {}).get("detections", []):
        status[row["id"]] = row
    techniques = {}
    for item in detections:
        for technique in item["mitre"]:
            techniques.setdefault(technique, []).append(item)
    layer = {"name": "Enterprise SOC lab coverage", "domain": "enterprise-attack",
             "versions": {"layer": "4.5", "navigator": "5.1.0"},
             "description": "Generated by scripts/detections.py matrix. Scores: 3 native acceptance, "
                            "2 native replay only, 1 implemented but untested.",
             "techniques": []}
    rows = []
    for technique, items in sorted(techniques.items()):
        states = [status.get(item["id"], {}).get("state", "untested") for item in items]
        score = 3 if "native-verified" in states else 2 if "replay-verified" in states else 1
        meta = ATTACK["techniques"][technique]
        rows.append({"technique": technique, "name": meta["name"], "tactics": meta["tactics"],
                     "detections": [item["id"] for item in items], "states": states, "score": score})
        layer["techniques"].append({"techniqueID": technique, "score": score,
                                    "comment": ", ".join(f"{item['id']} ({state})" for item, state in zip(items, states))})
    return rows, layer


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate")
    builder = commands.add_parser("build")
    builder.add_argument("--check", action="store_true")
    builder.add_argument("--deploy", action="store_true", help="validate and hot-reload on the running manager")
    builder.add_argument("--allow-missing-corpus", action="store_true",
                         help="development only: compile while some corpora are still being captured")
    replayer = commands.add_parser("replay")
    replayer.add_argument("--container", default=os.environ.get("SOC_LOGTEST_CONTAINER", "enterprise-soc-manager"))
    replayer.add_argument("--engine", default=os.environ.get("SOC_CONTAINER_ENGINE", "podman"))
    replayer.add_argument("--report", type=Path)
    replayer.add_argument("--isolated", action="store_true", help="replay into a disposable manager container")
    replayer.add_argument("--image", default=os.environ.get("SOC_MANAGER_IMAGE", "docker.io/wazuh/wazuh-manager@"
                          "sha256:eabfa7ee4e63acb51c2130fa0583e30f843d030b091cf45a4fbd93d78fa21517"))
    replayer.add_argument("--only", nargs="*", default=[])
    capturer = commands.add_parser("capture")
    capturer.add_argument("archive")
    capturer.add_argument("--run", required=True)
    capturer.add_argument("--only", nargs="*", default=[])
    mapper = commands.add_parser("matrix")
    mapper.add_argument("--results", type=Path)
    mapper.add_argument("--out", type=Path, default=ROOT / "docs/evidence/attack-layer.json")
    args = parser.parse_args()
    detections = load()
    if args.command == "validate":
        errors, warnings = validate(detections)
        for message in warnings:
            print(f"warning: {message}")
        for message in errors:
            print(f"error: {message}")
        print(f"{len(detections)} detections, {len(errors)} error(s), {len(warnings)} warning(s)")
        return int(bool(errors))
    if args.command == "build":
        errors, _ = validate(detections)
        if args.allow_missing_corpus:
            errors = [message for message in errors if "no test corpus" not in message]
        if errors:
            print("\n".join(f"error: {message}" for message in errors))
            return 1
        text = build(detections)
        if args.check:
            current = OUTPUT.read_text() if OUTPUT.exists() else ""
            if current != text:
                print("detections/rules.xml is stale. Run scripts/detections.py build.")
                return 1
            print("detections/rules.xml matches the catalog")
            return 0
        OUTPUT.write_text(text)
        print(f"Compiled {len(detections)} detections into {OUTPUT.relative_to(ROOT)}")
        if args.deploy:
            print(f"Deployed: {deploy(text)}")
        return 0
    if args.command == "replay":
        errors, _ = validate(detections)
        if errors:
            print("\n".join(f"error: {message}" for message in errors))
            return 1
        if unknown := set(args.only) - {item["id"] for item in detections}:
            parser.error(f"unknown replay detection IDs: {', '.join(sorted(unknown))}")
        selected = [item for item in detections if not args.only or item["id"] in args.only]
        outcome = (isolated_replay(detections, args.engine, args.image, only=args.only) if args.isolated
                   else replay(selected, args.container, args.engine))
        for row in outcome:
            print(f'{row["detection"]:<6} {row["phase"]:<8} {"PASS" if row["passed"] else "FAIL"}  '
                  f'{row["case"].split(":", 1)[-1]} -> {[entry["rule"] for entry in row["fired"]][-3:]}')
        passed = sum(row["passed"] for row in outcome)
        print(f"{passed}/{len(outcome)} replay cases passed")
        if args.report:
            args.report.write_text(json.dumps({"cases": outcome, "passed": passed, "total": len(outcome)},
                                              indent=1) + "\n")
        return int(not outcome or passed != len(outcome))
    if args.command == "capture":
        print(json.dumps(capture(detections, args.archive, args.run, set(args.only)), indent=1))
        return 0
    results = json.loads(args.results.read_text()) if args.results else None
    rows, layer = matrix(detections, results)
    args.out.write_text(json.dumps(layer, indent=1) + "\n")
    print(json.dumps(rows, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
