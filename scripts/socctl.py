#!/usr/bin/env python3
"""Lightweight incident management and approval-based response for the Enterprise SOC lab.

Cases, timelines, action requests and a hash-chained audit trail are stored in the existing
Wazuh indexer, so the Wazuh dashboard can show them natively. Response actions run through the
authenticated Wazuh active-response channel and require a recorded approval by a second person.

  socctl.py triage [--since ISO] [--label simulated-exercise|native]
  socctl.py list [--status STATUS]          socctl.py show CASE
  socctl.py assign CASE USER --as ACTOR     socctl.py note CASE TEXT --as ACTOR
  socctl.py status CASE STATUS --as ACTOR   socctl.py collect CASE --as ACTOR
  socctl.py request CASE ACTION TARGET --as ACTOR
  socctl.py approve REQUEST --as ACTOR      socctl.py execute REQUEST --as ACTOR
  socctl.py rollback REQUEST --as ACTOR     socctl.py verify REQUEST --as ACTOR
  socctl.py close CASE --resolution TEXT --root-cause TEXT --as ACTOR
  socctl.py kpi [--out FILE]                socctl.py audit-verify
"""

import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import health

ROOT = health.ROOT
PLAYBOOKS = json.loads((ROOT / "config/soar/playbooks.json").read_text())
STATE = ROOT / "restricted/soar"
EVENTS = ROOT / "restricted/host-events/cases.jsonl"
ACTORS = STATE / "actors.json"
INDICES = {
    "soc-cases": {"case_id": "keyword", "title": "text", "status": "keyword", "severity": "keyword",
                  "priority": "keyword", "assignee": "keyword", "created": "date", "updated": "date",
                  "first_alert": "date", "last_alert": "date", "detected": "date", "resolved_at": "date",
                  "closed_at": "date", "detections": "keyword", "rule_ids": "keyword", "agents": "keyword",
                  "entities": "keyword", "dedup_key": "keyword", "alert_count": "integer", "mitre": "keyword",
                  "category": "keyword", "label": "keyword", "ti_confidence": "integer",
                  "mttd_seconds": "float", "mttr_seconds": "float", "resolution": "text", "root_cause": "text"},
    "soc-case-events": {"case_id": "keyword", "time": "date", "type": "keyword", "actor": "keyword",
                        "summary": "text", "alert_id": "keyword", "rule_id": "keyword"},
    "soc-actions": {"request_id": "keyword", "case_id": "keyword", "action": "keyword", "target": "keyword",
                    "agent": "keyword", "status": "keyword", "disruptive": "boolean", "requested_by": "keyword",
                    "approved_by": "keyword", "executed_by": "keyword", "requested_at": "date",
                    "approved_at": "date", "executed_at": "date", "rolled_back_at": "date", "verified_at": "date",
                    "result": "text", "rollback_result": "text", "verification": "text"},
    "soc-approvals": {"request_id": "keyword", "case_id": "keyword", "approved_by": "keyword",
                      "requested_by": "keyword", "approved_at": "date", "action": "keyword",
                      "target": "keyword", "agent": "keyword"},
    "soc-audit": {"seq": "long", "time": "date", "actor": "keyword", "operation": "keyword",
                  "object": "keyword", "prev_hash": "keyword", "hash": "keyword"},
}
SEVERITY_LEVEL = [(13, "critical"), (10, "high"), (7, "medium"), (0, "low")]
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
ENTITY_FIELDS = ("data.srcip", "data.src_ip", "data.app.client_ip", "data.win.eventdata.targetUserName",
                 "data.win.eventdata.memberName", "data.srcuser", "data.dstuser", "syscheck.path",
                 "data.win.eventdata.image", "data.dns.rrname", "data.soc_ti_enrichment.indicator")


def now():
    return datetime.now(timezone.utc)


def iso(moment=None):
    return (moment or now()).isoformat(timespec="milliseconds")


def get(record, dotted):
    for part in dotted.split("."):
        if not isinstance(record, dict):
            return None
        record = record.get(part)
    return record


ACTOR = None  # operator identity for this invocation; None means the automation service account
BACKEND_ROLES = {"soc_l1": "soc-l1", "soc_l2": "soc-l2", "soc_ir": "soc-ir", "soc_auditor": "soc-auditor",
                 "admin": "soc-admin"}


def idx(path, **kwargs):
    """Indexer call as the current operator, so the indexer's own role model enforces access."""
    if ACTOR is None:
        return health.indexer(path, **kwargs)
    import rbac
    try:
        return health.request("https://wazuh.indexer:9200" + path, username=ACTOR, password=rbac.secret_for(ACTOR),
                              **kwargs)
    except RuntimeError as exc:
        if "exit 22" in str(exc):
            raise PermissionError(f"The indexer refused {ACTOR}: {path.split('?')[0]}") from exc
        raise


def search(index, query, size=200, sort=None):
    body = {"size": size, "query": query, **({"sort": sort} if sort else {})}
    result = idx(f"/{index}/_search?allow_no_indices=true", method="POST", payload=body, timeout=20)
    return [{"_id": hit["_id"], **hit["_source"]} for hit in result["hits"]["hits"]]


def put(index, doc_id, document):
    idx(f"/{index}/_doc/{doc_id}?refresh=wait_for", method="PUT", payload=document, timeout=20)


def ensure_indices():
    for index, fields in INDICES.items():
        try:
            health.indexer(f"/{index}", timeout=10)
        except RuntimeError:
            mappings = {"properties": {name: {"type": kind} for name, kind in fields.items()}}
            health.indexer(f"/{index}", method="PUT", timeout=20, payload={
                "settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": mappings})


# --- actors and authorization ------------------------------------------------------------------

def actor_role(actor):
    """The operator's role is whatever the indexer's security plugin says after authenticating them."""
    info = idx("/_plugins/_security/authinfo", timeout=10)
    if info.get("user_name") != actor:
        raise PermissionError(f"Authenticated as {info.get('user_name')}, not {actor}")
    roles = [BACKEND_ROLES[name] for name in info.get("backend_roles", []) if name in BACKEND_ROLES]
    if len(roles) != 1:
        raise PermissionError(f"{actor} has no single SOC role")
    return roles[0]


def authorize(actor, permission):
    role = actor_role(actor)
    if permission not in PLAYBOOKS["roles"][role]["can"]:
        audit(actor, "denied", permission, {"role": role})
        raise PermissionError(f"{actor} ({role}) is not allowed to {permission}")
    return role


# --- audit trail -------------------------------------------------------------------------------

def audit(actor, operation, obj, detail):
    """Append to a hash chain. Each record commits to the previous record's hash."""
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    chain = STATE / "audit.jsonl"
    previous, seq = "0" * 64, 0
    with chain.open("a+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.seek(0)
        lines = stream.read().splitlines()
        if lines:
            last = json.loads(lines[-1])
            previous, seq = last["hash"], last["seq"] + 1
        record = {"seq": seq, "time": iso(), "actor": actor, "operation": operation, "object": obj,
                  "detail": detail, "prev_hash": previous}
        record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        stream.write(json.dumps(record, sort_keys=True) + "\n")
    # The audit trail is written by the service identity, so even refused operators are recorded.
    health.indexer(f"/soc-audit/_doc/{seq:08d}?refresh=wait_for", method="PUT",
                   payload={**record, "detail": json.dumps(detail)}, timeout=20)
    emit("audit", {"operation": operation, "object": obj, "actor": actor, "seq": seq, "hash": record["hash"][:16]})
    return record


def emit(kind, payload):
    EVENTS.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with EVENTS.open("a") as stream:
        stream.write(json.dumps({"soc_case": {"event": kind, "time": iso(), **payload}}) + "\n")


def timeline(case_id, kind, actor, summary, **extra):
    event_id = f"{case_id}-{int(time.time() * 1000)}-{secrets.token_hex(2)}"
    put("soc-case-events", event_id, {"case_id": case_id, "time": iso(), "type": kind, "actor": actor,
                                      "summary": summary, **extra})


# --- triage ------------------------------------------------------------------------------------

def catalog():
    import detections
    return {str(item["rule"]["id"]): item for item in detections.load()}


def severity_for(alert, detection):
    if detection:
        return detection["severity"]
    level = int(alert["rule"]["level"])
    return next(name for floor, name in SEVERITY_LEVEL if level >= floor)


def bump(severity):
    order = ["low", "medium", "high", "critical"]
    return order[min(len(order) - 1, order.index(severity) + 1)]


def entity_of(alert):
    for name in ENTITY_FIELDS:
        value = get(alert, name)
        if isinstance(value, str) and value:
            return f"{name.rsplit('.', 1)[-1]}={value}"
    return "none"


def next_case_id():
    year = now().year
    existing = search("soc-cases", {"prefix": {"case_id": f"SOC-{year}-"}}, size=1,
                      sort=[{"created": "desc"}])
    number = int(existing[0]["case_id"].rsplit("-", 1)[1]) + 1 if existing else 1
    return f"SOC-{year}-{number:04d}"


def assignee_for(severity, detection, alert):
    if severity == "critical":
        return "soc.ir"
    category = (detection or {}).get("category", "")
    if detection and detection["platform"] in {"ad", "windows"} or category in {"privilege-escalation", "credential-access"}:
        return "soc.l2"
    return "soc.l1"


EXERCISE_MARKERS = re.compile(r"socval|soc-lab|soc_run|SocVal|soc-[0-9a-f]{8}|lab-[0-9a-f]{8}|socnew-|socbad-|"
                              r"socusr-|unapproved\.soc\.test|ti-[0-9a-f]{8}|soc_selftest")


def label_for(alert, default):
    """Alerts produced by the lab's own exercises are labelled as simulations, never as real incidents."""
    if default != "auto":
        return default
    return "simulated-exercise" if EXERCISE_MARKERS.search(json.dumps(alert)) else "native"


def triage(since, label, actor="soc-automation"):
    ensure_indices()
    rules = catalog()
    checkpoint = STATE / "triage-checkpoint"
    start = since or (checkpoint.read_text().strip() if checkpoint.exists() else iso(now() - timedelta(hours=1)))
    query = {"bool": {"filter": [{"range": {"timestamp": {"gt": start}}}],
                      "should": [{"range": {"rule.level": {"gte": 8}}}, {"term": {"rule.groups": "soc_ti_match"}}],
                      "minimum_should_match": 1,
                      "must_not": [{"terms": {"rule.groups": ["soc_exercise", "soc_fixture", "soc_platform"]}}]}}
    alerts = search("wazuh-alerts-4.x-*", query, size=500, sort=[{"timestamp": "asc"}])
    opened, updated = [], []
    for alert in alerts:
        rule_id = str(alert["rule"]["id"])
        detection = rules.get(rule_id)
        key = f'{detection["id"] if detection else rule_id}|{alert["agent"]["name"]}|{entity_of(alert)}'
        existing = search("soc-cases", {"bool": {"filter": [{"term": {"dedup_key": key}}],
                                                 "must_not": [{"term": {"status": "closed"}}]}}, size=1)
        source_alert = get(alert, "data.soc_ti_enrichment.source_alert_id")
        if source_alert:
            # Enrichment belongs to the case of the alert it enriches.
            existing = search("soc-cases", {"term": {"alert_ids": source_alert}}, size=1) or existing
        severity = severity_for(alert, detection)
        labels = alert.get("agent", {}).get("labels", {}) or {}
        if (labels.get("soc", {}) or {}).get("criticality") == "critical" and severity in {"medium", "high"}:
            severity = bump(severity)
        if existing:
            case = existing[0]
            if alert["id"] in case.get("alert_ids", []):
                continue
            case["alert_ids"] = case.get("alert_ids", []) + [alert["id"]]
            case["alert_count"] = len(case["alert_ids"])
            case["last_alert"] = alert["timestamp"]
            if source_alert:
                case["ti_confidence"] = max(int(case.get("ti_confidence") or 0),
                                            int(get(alert, "data.soc_ti_enrichment.confidence") or 0))
            case["updated"] = iso()
            case.pop("_id", None)
            put("soc-cases", case["case_id"], case)
            timeline(case["case_id"], "alert", actor, f'Correlated alert {rule_id}: {alert["rule"]["description"]}',
                     alert_id=alert["id"], rule_id=rule_id)
            updated.append(case["case_id"])
            continue
        case_id = next_case_id()
        category = (detection or {}).get("category", "default")
        playbook = PLAYBOOKS["playbooks"].get(category, PLAYBOOKS["playbooks"]["default"])
        source_time = next((value for value in (get(alert, "data.win.system.systemTime"), get(alert, "data.app.event_time"),
                                                get(alert, "data.timestamp")) if isinstance(value, str)), alert["timestamp"])
        case = {"case_id": case_id, "title": (detection or {}).get("title") or alert["rule"]["description"],
                "status": "new", "severity": severity, "priority": PRIORITY[severity],
                "assignee": assignee_for(severity, detection, alert), "created": iso(), "updated": iso(),
                "first_alert": alert["timestamp"], "last_alert": alert["timestamp"], "detected": alert["timestamp"],
                "event_time": source_time,
                "detections": [detection["id"]] if detection else [], "rule_ids": [rule_id],
                "agents": [alert["agent"]["name"]], "entities": [entity_of(alert)], "dedup_key": key,
                "alert_ids": [alert["id"]], "alert_count": 1, "mitre": (detection or {}).get("mitre", []),
                "category": category, "label": label_for(alert, label), "recommendations": playbook["recommendations"],
                "available_actions": playbook["actions"], "ti_confidence": int(get(alert, "data.soc_ti_enrichment.confidence") or 0)}
        put("soc-cases", case_id, case)
        timeline(case_id, "opened", actor, f'Opened from alert {rule_id} on {alert["agent"]["name"]}',
                 alert_id=alert["id"], rule_id=rule_id)
        audit(actor, "case.open", case_id, {"rule": rule_id, "severity": severity, "assignee": case["assignee"]})
        emit("opened", {"case_id": case_id, "priority": case["priority"], "severity": severity,
                        "assignee": case["assignee"], "title": case["title"], "label": case["label"]})
        opened.append(case_id)
    if alerts:
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        checkpoint.write_text(alerts[-1]["timestamp"])
    return {"alerts": len(alerts), "opened": opened, "updated": sorted(set(updated))}


# --- case operations ---------------------------------------------------------------------------

def load_case(case_id):
    found = search("soc-cases", {"term": {"case_id": case_id}}, size=1)
    if not found:
        raise KeyError(f"Unknown case {case_id}")
    case = found[0]
    case.pop("_id", None)
    return case


def save_case(case):
    case["updated"] = iso()
    put("soc-cases", case["case_id"], case)


def set_status(case_id, status, actor):
    authorize(actor, "status")
    case = load_case(case_id)
    if status not in PLAYBOOKS["transitions"][case["status"]]:
        raise ValueError(f'Transition {case["status"]} -> {status} is not allowed')
    previous, case["status"] = case["status"], status
    if status == "resolved":
        case["resolved_at"] = iso()
    save_case(case)
    timeline(case_id, "status", actor, f"{previous} -> {status}")
    audit(actor, "case.status", case_id, {"from": previous, "to": status})
    return case


def agent_id(name):
    items = health.api(f"/agents?name={name}&select=id,name,status")["data"]["affected_items"]
    item = next((entry for entry in items if entry["name"] == name), None)
    if not item or item["status"] != "active":
        raise RuntimeError(f"Agent {name} is not active")
    return item["id"]


def run_action(request_id, action, target, agent, script, deadline=60):
    """Send one allowlisted action and wait for the endpoint's result record."""
    started = now() - timedelta(seconds=2)
    payload = {"command": f"!{script}", "arguments": [request_id, action, target]}
    if ACTOR is None:
        health.api(f"/active-response?agents_list={agent_id(agent)}", method="PUT", payload=payload)
    else:
        # Execute with the operator's own Wazuh API identity: Wazuh RBAC decides, not this script.
        import rbac
        status = rbac.as_user(ACTOR, f"https://wazuh.manager:55000/active-response?agents_list={agent_id(agent)}",
                              "PUT", payload, token=rbac.wazuh_token(ACTOR))
        if status == 403:
            raise PermissionError(f"Wazuh API denied active response to {ACTOR}")
        if rbac.access_result(status, "PUT") != "allow":
            raise RuntimeError(f"Active response request failed with HTTP {status}")
    expires = time.monotonic() + deadline
    while time.monotonic() < expires:
        time.sleep(3)
        output = subprocess.run([health.PODMAN, "exec", health.MANAGER, "grep", "-h", f'"request":"{request_id}"',
                                 "/var/ossec/logs/archives/archives.json"], capture_output=True, text=True).stdout
        for line in reversed(output.splitlines()):
            event = json.loads(line)
            record = (event.get("data") or {}).get("soc_response") or {}
            if (record.get("request") == request_id and record.get("action") == action
                and (event.get("agent") or {}).get("name") == agent
                and datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")) >= started):
                return record
    raise RuntimeError(f"No result for {action} on {agent} within {deadline}s")


def load_request(request_id):
    found = search("soc-actions", {"term": {"request_id": request_id}}, size=1)
    if not found:
        raise KeyError(f"Unknown request {request_id}")
    request = found[0]
    request.pop("_id", None)
    return request


def request_action(case_id, action, target, actor):
    authorize(actor, "request")
    case = load_case(case_id)
    if action not in case.get("available_actions", []):
        raise ValueError(f"Action {action} is not in this case's playbook")
    spec = PLAYBOOKS["actions"][action]
    request_id = f"REQ-{now():%Y%m%d}-{secrets.token_hex(3)}"
    request = {"request_id": request_id, "case_id": case_id, "action": action, "target": target,
               "agent": case["agents"][0], "status": "requested", "disruptive": spec["disruptive"],
               "requested_by": actor, "requested_at": iso()}
    put("soc-actions", request_id, request)
    timeline(case_id, "action_request", actor, f"Requested {action} on {target} ({request_id})")
    audit(actor, "action.request", request_id, {"case": case_id, "action": action, "target": target})
    return request


APPROVAL_FIELDS = ("request_id", "case_id", "action", "target", "agent", "approved_by", "requested_by", "approved_at")


def approve(request_id, actor):
    authorize(actor, "approve")
    request = load_request(request_id)
    if request["status"] != "requested":
        raise ValueError(f'{request_id} is {request["status"]}')
    if request["requested_by"] == actor:
        audit(actor, "denied", "approve", {"request": request_id, "reason": "requester cannot approve"})
        raise PermissionError("The requester cannot approve their own response action")
    request.update(status="approved", approved_by=actor, approved_at=iso())
    # Approvals live in an index that only responders and administrators can write.
    put("soc-approvals", request_id, {key: request[key] for key in APPROVAL_FIELDS})
    put("soc-actions", request_id, request)
    timeline(request["case_id"], "approval", actor, f"Approved {request['action']} ({request_id})")
    audit(actor, "action.approve", request_id, {"case": request["case_id"]})
    return request


def execute(request_id, actor):
    authorize(actor, "execute")
    request = load_request(request_id)
    if request["status"] != "approved":
        raise PermissionError(f'{request_id} must be approved before execution (status {request["status"]})')
    approvals = search("soc-approvals", {"term": {"request_id": request_id}}, size=2)
    if len(approvals) != 1 or any(not request.get(key) or approvals[0].get(key) != request[key]
                                  for key in APPROVAL_FIELDS) or request["approved_by"] == request["requested_by"]:
        audit(actor, "denied", "execute", {"request": request_id, "reason": "no matching scoped approval"})
        raise PermissionError(f"{request_id} needs a matching approval for its endpoint and target. Request a new approval.")
    spec = PLAYBOOKS["actions"][request["action"]]
    result = run_action(request_id, request["action"], request["target"], request["agent"], spec["script"])
    request.update(status="executed" if result["status"] in {"applied", "collected"} else "failed",
                   executed_by=actor, executed_at=iso(), result=json.dumps(result))
    put("soc-actions", request_id, request)
    timeline(request["case_id"], "execution", actor, f'{request["action"]}: {result["status"]} {result["detail"][:200]}')
    audit(actor, "action.execute", request_id, {"status": result["status"]})
    return request


def rollback(request_id, actor):
    authorize(actor, "rollback")
    request = load_request(request_id)
    spec = PLAYBOOKS["actions"][request["action"]]
    if not spec.get("rollback") or request["status"] != "executed":
        raise ValueError(f'{request_id} has no rollback or was not executed')
    result = run_action(request_id, spec["rollback"], request["target"], request["agent"], spec["script"])
    request.update(status="rolled-back" if result["status"] == "rolled-back" else "rollback-failed",
                   rolled_back_at=iso(), rollback_result=json.dumps(result))
    put("soc-actions", request_id, request)
    timeline(request["case_id"], "rollback", actor, f'{spec["rollback"]}: {result["status"]} {result["detail"][:200]}')
    audit(actor, "action.rollback", request_id, {"status": result["status"]})
    return request


def verify(request_id, actor):
    authorize(actor, "verify")
    request = load_request(request_id)
    spec = PLAYBOOKS["actions"][request["action"]]
    if not spec.get("verify"):
        raise ValueError("This action has no verification probe")
    released = request["status"] in {"rolled-back", "rollback-verified"}
    if not released and request["status"] != "executed":
        raise ValueError(f'{request_id} must be executed or rolled back before verification')
    result = run_action(request_id, "verify", spec["verify"].format(target=request["target"]), request["agent"],
                        spec["script"])
    expected = spec.get("verify_released") if released else spec.get("verify_contained")
    ok = bool(result["status"] == "verified" and expected and re.search(expected, result["detail"]))
    request.update(verified_at=iso(), verification=json.dumps({**result, "expected": expected, "passed": ok}))
    if released:
        request["status"] = "rollback-verified" if ok else "rolled-back"
    put("soc-actions", request_id, request)
    timeline(request["case_id"], "verification", actor, f'Verification {"passed" if ok else "failed"}: {result["detail"][:200]}')
    audit(actor, "action.verify", request_id, {"passed": ok, "detail": result["detail"][:200]})
    return request


def collect(case_id, actor):
    authorize(actor, "collect")
    case = load_case(case_id)
    request_id = f"EVD-{now():%Y%m%d}-{secrets.token_hex(3)}"
    platform = "windows" if case["agents"][0].startswith("lab-") else "linux"
    script = "soc-response.cmd" if platform == "windows" else PLAYBOOKS["actions"]["collect"]["script"]
    result = run_action(request_id, "collect", "-", case["agents"][0], script)
    timeline(case_id, "evidence", actor, f"Collected volatile evidence ({request_id})", evidence=result["detail"][:4000])
    audit(actor, "case.evidence", case_id, {"request": request_id, "bytes": len(result["detail"])})
    return {"request_id": request_id, "evidence_bytes": len(result["detail"])}


def close(case_id, resolution, root_cause, actor):
    authorize(actor, "close")
    case = load_case(case_id)
    if case["status"] != "resolved":
        raise ValueError("Resolve the case before closing it")
    reversible = [name for name, action in PLAYBOOKS["actions"].items() if action.get("rollback")]
    open_actions = search("soc-actions", {"bool": {"filter": [
        {"term": {"case_id": case_id}}, {"term": {"disruptive": True}}, {"terms": {"action": reversible}},
        {"terms": {"status": ["approved", "executed", "rolled-back", "rollback-failed"]}},
    ]}}, size=1)
    if open_actions:
        raise ValueError(f'Verify rollback before closure. Outstanding action {open_actions[0]["request_id"]}')
    case.update(status="closed", closed_at=iso(), resolution=resolution, root_cause=root_cause)
    start = datetime.fromisoformat(case["event_time"].replace("Z", "+00:00"))
    detected = datetime.fromisoformat(case["detected"].replace("Z", "+00:00"))
    case["mttd_seconds"] = round((detected - start).total_seconds(), 3)
    case["mttr_seconds"] = round((datetime.fromisoformat(case["resolved_at"]) - detected).total_seconds(), 3)
    save_case(case)
    timeline(case_id, "closure", actor, f"Closed: {resolution}")
    audit(actor, "case.close", case_id, {"mttd": case["mttd_seconds"], "mttr": case["mttr_seconds"]})
    emit("closed", {"case_id": case_id, "mttd_seconds": case["mttd_seconds"], "mttr_seconds": case["mttr_seconds"]})
    return case


def audit_verify():
    previous, problems, count = "0" * 64, [], 0
    with (STATE / "audit.jsonl").open() as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        lines = stream.read().splitlines()
    for line in lines:
        record = json.loads(line)
        claimed = record.pop("hash")
        if record["prev_hash"] != previous:
            problems.append(f'seq {record["seq"]}: broken link')
        if hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest() != claimed:
            problems.append(f'seq {record["seq"]}: content changed')
        previous, count = claimed, count + 1
    return {"records": count, "head": previous[:16], "intact": not problems, "problems": problems}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, *positional, actor=True, **options):
        sub = commands.add_parser(name)
        for item in positional:
            sub.add_argument(item)
        if actor:
            sub.add_argument("--as", dest="actor", required=True)
        for option, kwargs in options.items():
            sub.add_argument(f"--{option.replace('_', '-')}", **kwargs)
        return sub

    command("triage", actor=False, since={}, label={"default": "auto"})
    command("list", actor=False, status={})
    command("show", "case", actor=False)
    command("assign", "case", "user")
    command("note", "case", "text")
    command("status", "case", "new_status")
    command("collect", "case")
    command("request", "case", "action", "target")
    for name in ("approve", "execute", "rollback", "verify"):
        command(name, "request")
    command("close", "case", resolution={"required": True}, root_cause={"required": True})
    command("audit-verify", actor=False)
    args = parser.parse_args()
    os.umask(0o077)
    global ACTOR
    ACTOR = getattr(args, "actor", None)
    if args.command == "triage":
        result = triage(args.since, args.label)
    elif args.command == "list":
        query = {"term": {"status": args.status}} if args.status else {"match_all": {}}
        result = [{key: case.get(key) for key in ("case_id", "status", "priority", "severity", "assignee", "title",
                                                   "alert_count")}
                  for case in search("soc-cases", query, size=200, sort=[{"created": "desc"}])]
    elif args.command == "show":
        result = {"case": load_case(args.case),
                  "timeline": search("soc-case-events", {"term": {"case_id": args.case}}, size=200,
                                     sort=[{"time": "asc"}]),
                  "actions": search("soc-actions", {"term": {"case_id": args.case}}, size=50)}
    elif args.command == "assign":
        authorize(args.actor, "assign")
        case = load_case(args.case)
        previous, case["assignee"] = case.get("assignee"), args.user
        save_case(case)
        timeline(args.case, "assignment", args.actor, f"{previous} -> {args.user}")
        result = audit(args.actor, "case.assign", args.case, {"from": previous, "to": args.user})
    elif args.command == "note":
        authorize(args.actor, "note")
        load_case(args.case)
        timeline(args.case, "note", args.actor, args.text)
        result = audit(args.actor, "case.note", args.case, {"length": len(args.text)})
    elif args.command == "status":
        result = set_status(args.case, args.new_status, args.actor)
    elif args.command == "collect":
        result = collect(args.case, args.actor)
    elif args.command == "request":
        result = request_action(args.case, args.action, args.target, args.actor)
    elif args.command in {"approve", "execute", "rollback", "verify"}:
        result = {"approve": approve, "execute": execute, "rollback": rollback, "verify": verify}[args.command](
            args.request, args.actor)
    elif args.command == "close":
        result = close(args.case, args.resolution, args.root_cause, args.actor)
    else:
        result = audit_verify()
    print(json.dumps(result, indent=1, default=str))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PermissionError as exc:
        sys.exit(f"Denied: {exc}")
    except (KeyError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"{type(exc).__name__}: {exc}")
