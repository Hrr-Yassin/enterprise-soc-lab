#!/usr/bin/env python3
"""Role-based access control for SOC operators, enforced by the indexer and the Wazuh API.

  rbac.py apply     create or update roles, users and mappings (idempotent; secrets stay private)
  rbac.py verify    exercise every role against allowed and denied operations; write evidence

Roles: soc.l1 (triage), soc.l2 (investigate, request response), soc.ir (approve and execute
response), soc.admin (administration), soc.auditor (read-only, including the audit trail).
Approvals live in their own index that only responders and administrators can write, and active
response can only be executed with a Wazuh API identity that holds the responder policy.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

import health

ROOT = health.ROOT
SECRETS = ROOT / "restricted/rbac"
READ = ["read", "indices:data/read/*", "indices:admin/mappings/get", "indices:admin/get"]
WRITE = ["indices:data/write/index", "indices:data/write/bulk*", "indices:data/write/update",
         "indices:admin/create", "indices:admin/mapping/put"]
ALERTS = ["wazuh-alerts-*", "wazuh-archives-*", "wazuh-monitoring-*", "wazuh-statistics-*"]
SOC_READ = ["soc-*"]
ROLES = {
    "soc_l1": {"write": ["soc-cases", "soc-case-events", "soc-audit"], "wazuh": ["readonly"]},
    "soc_l2": {"write": ["soc-cases", "soc-case-events", "soc-audit", "soc-actions"], "wazuh": ["readonly"]},
    "soc_ir": {"write": ["soc-cases", "soc-case-events", "soc-audit", "soc-actions", "soc-approvals"],
               "wazuh": ["readonly", "soc_responder"]},
    "soc_auditor": {"write": [], "wazuh": ["readonly"]},
}
USERS = {"soc.l1": "soc_l1", "soc.l2": "soc_l2", "soc.ir": "soc_ir", "soc.auditor": "soc_auditor",
         "soc.admin": "all_access"}


def secret_for(user):
    SECRETS.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = SECRETS / f"{user}.secret"
    if not path.exists():
        # Wazuh API policy: 8-64 characters with upper, lower, digit and symbol.
        value = "Soc!" + secrets.token_urlsafe(24) + "9a"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(value)
    return path.read_text().strip()


def security(path, method="GET", payload=None):
    return health.indexer(f"/_plugins/_security/api/{path}", method=method, payload=payload, timeout=20)


def apply_indexer():
    for role, spec in ROLES.items():
        permissions = [{"index_patterns": ALERTS + SOC_READ, "allowed_actions": READ}]
        if spec["write"]:
            permissions.append({"index_patterns": spec["write"], "allowed_actions": WRITE})
        security(f"roles/{role}", "PUT", {
            "description": f"Enterprise SOC lab role {role}",
            "cluster_permissions": ["cluster_composite_ops_ro", "indices:data/read/scroll*"],
            "index_permissions": permissions,
            "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]})
    for user, role in USERS.items():
        # The reserved all_access mapping already includes the admin backend role.
        security(f"internalusers/{user}", "PUT", {
            "password": secret_for(user), "backend_roles": ["admin"] if role == "all_access" else [role],
            "attributes": {"soc_role": role, "managed_by": "scripts/rbac.py"}})
    for role in list(ROLES) + ["kibana_user"]:
        users = [user for user, mapped in USERS.items() if mapped == role or (role == "kibana_user" and mapped != "all_access")]
        current = {}
        try:
            current = security(f"rolesmapping/{role}").get(role, {})
        except RuntimeError:
            pass
        merged = sorted(set(current.get("users", [])) | set(users))
        security(f"rolesmapping/{role}", "PUT", {"users": merged, "backend_roles": current.get("backend_roles", []),
                                                 "hosts": current.get("hosts", [])})


def apply_wazuh():
    roles = {item["name"]: item["id"] for item in health.api("/security/roles?limit=500")["data"]["affected_items"]}
    if "soc_responder" not in roles:
        wanted = {"actions": ["active-response:command"], "resources": ["agent:id:*"], "effect": "allow"}
        # Wazuh rejects duplicate policy bodies; the built-in agents_commands policy grants exactly this.
        existing_policy = next((item["id"] for item in health.api("/security/policies?limit=500")["data"]["affected_items"]
                                if item["policy"] == wanted), None)
        if existing_policy is None:
            existing_policy = health.api("/security/policies", method="POST", payload={
                "name": "soc_active_response", "policy": wanted})["data"]["affected_items"][0]["id"]
        policy_id = existing_policy
        role = health.api("/security/roles", method="POST", payload={"name": "soc_responder"})
        roles["soc_responder"] = role["data"]["affected_items"][0]["id"]
        health.api(f"/security/roles/{roles['soc_responder']}/policies?policy_ids={policy_id}", method="POST")
    existing = {item["username"]: item["id"] for item in health.api("/security/users?limit=500")["data"]["affected_items"]}
    for user, role in USERS.items():
        wanted = ["administrator"] if role == "all_access" else ROLES[role]["wazuh"]
        if user not in existing:
            created = health.api("/security/users", method="POST", payload={"username": user, "password": secret_for(user)})
            existing[user] = created["data"]["affected_items"][0]["id"]
        else:
            health.api(f"/security/users/{existing[user]}", method="PUT", payload={"password": secret_for(user)})
        ids = ",".join(str(roles[name]) for name in wanted)
        health.api(f"/security/users/{existing[user]}/roles?role_ids={ids}", method="POST")


def as_user(user, url, method="GET", payload=None, token=None):
    """Return the HTTP status for one request made with the user's own identity."""
    args = ["curl", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "10",
            "--cacert", health.CA, "--request", method, "--config", "-", url]
    settings = []
    if token:
        settings.append(f'header = "Authorization: Bearer {token}"')
    else:
        auth = base64.b64encode(f"{user}:{secret_for(user)}".encode()).decode()
        settings.append(f'header = "Authorization: Basic {auth}"')
    if payload is not None:
        settings += ['header = "Content-Type: application/json"', "data = " + json.dumps(json.dumps(payload))]
    result = subprocess.run([health.PODMAN, "exec", "-i", health.MANAGER, *args], input="\n".join(settings),
                            text=True, capture_output=True, timeout=20)
    return int(result.stdout or 0)


def wazuh_token(user):
    auth = base64.b64encode(f"{user}:{secret_for(user)}".encode()).decode()
    result = subprocess.run([health.PODMAN, "exec", "-i", health.MANAGER, "curl", "--silent", "--max-time", "10",
                             "--cacert", health.CA, "--request", "POST", "--config", "-",
                             "https://wazuh.manager:55000/security/user/authenticate"],
                            input=f'header = "Authorization: Basic {auth}"', text=True, capture_output=True, timeout=20)
    return json.loads(result.stdout)["data"]["token"]


CHECKS = [
    # (name, kind, method, path, payload, allowed roles)
    ("search alerts", "indexer", "POST", "/wazuh-alerts-4.x-*/_search?size=0", {"query": {"match_all": {}}},
     {"soc_l1", "soc_l2", "soc_ir", "soc_auditor", "all_access"}),
    ("read audit trail", "indexer", "POST", "/soc-audit/_search?size=0", {"query": {"match_all": {}}},
     {"soc_l1", "soc_l2", "soc_ir", "soc_auditor", "all_access"}),
    ("add case note", "indexer", "PUT", "/soc-case-events/_doc/rbac-check-{user}", {"case_id": "RBAC", "type": "note"},
     {"soc_l1", "soc_l2", "soc_ir", "all_access"}),
    ("request response action", "indexer", "PUT", "/soc-actions/_doc/rbac-check-{user}", {"request_id": "RBAC"},
     {"soc_l2", "soc_ir", "all_access"}),
    ("approve response action", "indexer", "PUT", "/soc-approvals/_doc/rbac-check-{user}", {"request_id": "RBAC"},
     {"soc_ir", "all_access"}),
    ("delete alert index", "indexer", "DELETE", "/wazuh-alerts-4.x-rbac-probe-{user}", None, {"all_access"}),
    ("change security roles", "indexer", "GET", "/_plugins/_security/api/internalusers", None, {"all_access"}),
    ("list agents", "wazuh", "GET", "/agents?limit=1", None, {"soc_l1", "soc_l2", "soc_ir", "soc_auditor", "all_access"}),
    ("execute active response", "wazuh", "PUT", "/active-response?agents_list=001",
     {"command": "!soc-response.sh", "arguments": ["rbac-check-00", "verify", "ip:127.0.0.2"]}, {"soc_ir", "all_access"}),
    # Wazuh's built-in readonly role may read configuration; it may not change it.
    ("read manager configuration", "wazuh", "GET", "/manager/configuration?section=global", None,
     {"soc_l1", "soc_l2", "soc_ir", "soc_auditor", "all_access"}),
    # A modification probe without side effects: the group does not exist.
    ("delete agent group", "wazuh", "DELETE", "/groups?groups_list=rbac-probe-nonexistent", None, {"all_access"}),
]


def access_result(status, method):
    if 200 <= status < 300 or (method == "DELETE" and status == 404):
        return "allow"
    if status == 403:
        return "deny"
    return "probe-error"


def verify():
    rows = []
    tokens = {user: wazuh_token(user) for user in USERS}
    for user, role in USERS.items():
        for name, kind, method, path, payload, allowed in CHECKS:
            path = path.replace("{user}", user.replace(".", "-"))
            if kind == "indexer":
                status = as_user(user, "https://wazuh.indexer:9200" + path, method, payload)
            else:
                status = as_user(user, "https://wazuh.manager:55000" + path, method, payload, token=tokens[user])
            expected = "allow" if role in allowed else "deny"
            # 404 on a delete means the call was authorized but the probe index does not exist.
            observed = access_result(status, method)
            rows.append({"user": user, "role": role, "operation": name, "http_status": status,
                         "expected": expected, "observed": observed, "passed": observed == expected})
    for doc in ("soc-case-events", "soc-actions", "soc-approvals"):
        for user in USERS:
            try:
                health.indexer(f"/{doc}/_doc/rbac-check-{user.replace('.', '-')}", method="DELETE", timeout=10)
            except RuntimeError:
                pass
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("apply", "verify"))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "apply":
        import socctl
        socctl.ensure_indices()
        apply_indexer()
        apply_wazuh()
        print(json.dumps({"users": sorted(USERS), "roles": sorted(ROLES) + ["all_access"]}))
        return 0
    rows = verify()
    for row in rows:
        print(f'{row["user"]:<12} {row["operation"]:<28} {row["http_status"]}  expected {row["expected"]:<5} '
              f'{"PASS" if row["passed"] else "FAIL"}')
    passed = sum(row["passed"] for row in rows)
    print(f"{passed}/{len(rows)} authorization checks behaved as designed")
    if args.report:
        args.report.write_text(json.dumps({"checks": rows, "passed": passed, "total": len(rows)}, indent=1) + "\n")
    return int(passed != len(rows))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"{type(exc).__name__}: {exc}")
