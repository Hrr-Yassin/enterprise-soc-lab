#!/usr/bin/env python3
"""Backup, isolated restore validation and retention for the Enterprise SOC lab.

  backup.py create                    encrypted backup set in restricted/backups/<stamp>/
  backup.py restore-test [STAMP]      restore into an isolated context and verify; measures RTO
  backup.py retention                 confirm the seven-day alert policy and prune old backup sets

Contents: manager configuration, rules, lists, agent groups and keys, Wazuh API RBAC database,
dashboard saved objects (.kibana), incident records (soc-*), the audit chain, TI state and the
alerts of the last two days. The set is encrypted with a private Fernet key; only the manifest of
digests and counts is readable without it, and nothing in a backup set is published.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timedelta, timezone

import health

ROOT = health.ROOT
STORE = ROOT / "restricted/backups"
KEY = STORE / "backup.key"
INDICES = ["soc-cases", "soc-case-events", "soc-actions", "soc-approvals", "soc-audit", ".kibana_1"]
MANAGER_PATHS = ["/var/ossec/etc/ossec.conf", "/var/ossec/etc/rules", "/var/ossec/etc/lists", "/var/ossec/etc/shared",
                 "/var/ossec/etc/client.keys", "/var/ossec/api/configuration/security/rbac.db"]
KEEP = 7


def fernet():
    from cryptography.fernet import Fernet
    STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not KEY.exists():
        descriptor = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(Fernet.generate_key())
    return Fernet(KEY.read_bytes())


def export_index(index, query=None):
    """Scroll an index into NDJSON. Returns (bytes, count, content digest)."""
    lines, digest = [], hashlib.sha256()
    try:
        result = health.indexer(f"/{index}/_search?scroll=2m&size=500", method="POST",
                                payload={"query": query or {"match_all": {}}, "sort": ["_doc"]}, timeout=60)
    except RuntimeError:
        return b"", 0, digest.hexdigest()
    while True:
        hits = result["hits"]["hits"]
        if not hits:
            break
        for hit in sorted(hits, key=lambda item: item["_id"]):
            line = json.dumps({"_id": hit["_id"], "_source": hit["_source"]}, sort_keys=True, separators=(",", ":"))
            lines.append(line)
        result = health.indexer("/_search/scroll", method="POST",
                                payload={"scroll": "2m", "scroll_id": result["_scroll_id"]}, timeout=60)
    for line in sorted(lines):
        digest.update(line.encode() + b"\n")
    return ("\n".join(lines) + "\n").encode() if lines else b"", len(lines), digest.hexdigest()


def manager_archive():
    tar = subprocess.run([health.PODMAN, "exec", health.MANAGER, "tar", "-czf", "-", *MANAGER_PATHS],
                         capture_output=True, check=True, timeout=180)
    return tar.stdout


def create():
    started = time.monotonic()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = STORE / stamp
    target.mkdir(mode=0o700, parents=True)
    payload = io.BytesIO()
    manifest = {"created": datetime.now(timezone.utc).isoformat(), "stamp": stamp, "artifacts": {}, "indices": {}}
    with tarfile.open(fileobj=payload, mode="w:gz") as bundle:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            bundle.addfile(info, io.BytesIO(data))
            manifest["artifacts"][name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        add("manager/var-ossec.tar.gz", manager_archive())
        for relative in ("config/agent-groups", "config/manager", "detections/rules.xml", "restricted/soar/audit.jsonl",
                         "restricted/ti/indicators.json", "restricted/ti/lab-watchlist.json",
                         "restricted/wazuh/native/manager/etc/ossec.conf"):
            path = ROOT / relative
            if path.is_dir():
                for file in sorted(path.rglob("*")):
                    if file.is_file():
                        add(f"files/{file.relative_to(ROOT)}", file.read_bytes())
            elif path.exists():
                add(f"files/{relative}", path.read_bytes())
        # Alerts are kept per daily index so each restores with its own mapping.
        days = {(datetime.now(timezone.utc) - timedelta(days=offset)).strftime("%Y.%m.%d") for offset in (0, 1)}
        daily = [row["index"] for row in health.indexer("/_cat/indices/wazuh-alerts-4.x-*?format=json&h=index")
                 if row["index"].rsplit("-", 1)[-1] in days]
        exports = [(index, None) for index in INDICES] + [(index, None) for index in sorted(daily)]
        for index, query in exports:
            data, count, digest = export_index(index, query)
            name = index.replace("wazuh-alerts-4.x-", "alerts-") if index.startswith("wazuh-alerts") else index.lstrip(".")
            add(f"indices/{name}.ndjson.gz", gzip.compress(data))
            manifest["indices"][name] = {"source": index, "documents": count, "content_sha256": digest}
        add("manifest.json", json.dumps(manifest, indent=1).encode())
    sealed = fernet().encrypt(payload.getvalue())
    (target / "backup.tar.gz.fernet").write_bytes(sealed)
    public = {key: manifest[key] for key in ("created", "stamp", "indices")}
    public["artifacts"] = {name: meta for name, meta in manifest["artifacts"].items() if not name.startswith("files/restricted")}
    public["encrypted_bytes"] = len(sealed)
    public["seconds"] = round(time.monotonic() - started, 2)
    (target / "manifest.json").write_text(json.dumps(public, indent=1) + "\n")
    for path in target.iterdir():
        path.chmod(0o600)
    return public


def restore_test(stamp=None):
    """Restore into an isolated manager and renamed indices, then compare with the manifest."""
    started = time.monotonic()
    sets = sorted(path for path in STORE.iterdir() if path.is_dir())
    target = STORE / stamp if stamp else sets[-1]
    plain = fernet().decrypt((target / "backup.tar.gz.fernet").read_bytes())
    work = Path(tempfile.mkdtemp(prefix="soc-restore-"))
    report = {"backup": target.name, "checks": []}
    name = f"soc-restore-{target.name.lower()[:15]}"
    try:
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as bundle:
            bundle.extractall(work, filter="data")
        manifest = json.loads((work / "manifest.json").read_text())
        for item, meta in manifest["artifacts"].items():
            ok = hashlib.sha256((work / item).read_bytes()).hexdigest() == meta["sha256"]
            report["checks"].append({"check": f"digest {item}", "passed": ok})
        stage = work / "mount"
        (stage / "etc").mkdir(parents=True)
        with tarfile.open(work / "manager/var-ossec.tar.gz") as manager_tar:
            manager_tar.extractall(work / "manager/root", filter="data")
        restored = work / "manager/root/var/ossec/etc"
        for entry in ("ossec.conf", "rules", "lists"):
            source = restored / entry
            destination = stage / "etc" / entry
            shutil.copytree(source, destination) if source.is_dir() else shutil.copy(source, destination)
        for path in [stage, *stage.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        image = [line.split("=", 1)[1] for line in (ROOT / "config/central-images.env").read_text().splitlines()
                 if line.startswith("SOC_MANAGER_IMAGE=")][0]
        subprocess.run([health.PODMAN, "run", "-d", "--name", name, "--network", "none", "--memory", "2g",
                        "-v", f"{stage}:/wazuh-config-mount:ro,Z", image], check=True, capture_output=True, timeout=300)
        deadline = time.monotonic() + 240
        started_ok = False
        while time.monotonic() < deadline:
            log = subprocess.run([health.PODMAN, "exec", name, "grep", "-h", "Total rules enabled",
                                  "/var/ossec/logs/ossec.log"], capture_output=True, text=True).stdout
            if log:
                started_ok = True
                break
            time.sleep(3)
        critical = subprocess.run([health.PODMAN, "exec", name, "grep", "-c", "-E", "CRITICAL|(1220)",
                                   "/var/ossec/logs/ossec.log"], capture_output=True, text=True).stdout.strip()
        # The same framework query on both managers: enabled rules and custom rules loaded from files.
        probe = ("from wazuh.rule import get_rules\nimport json\n"
                 "print(json.dumps([get_rules(status='enabled', limit=1).total_affected_items,"
                 " get_rules(filename=['enterprise_soc.xml'], limit=1).total_affected_items]))")
        counts = {}
        for container in (name, health.MANAGER):
            result = subprocess.run([health.PODMAN, "exec", container, "/var/ossec/framework/python/bin/python3",
                                     "-c", probe], capture_output=True, text=True, timeout=120)
            counts[container] = json.loads(result.stdout.strip().splitlines()[-1]) if result.returncode == 0 else None
        report["checks"].append({"check": "isolated manager loads the restored ruleset",
                                 "isolated_enabled_and_custom": counts[name],
                                 "live_enabled_and_custom": counts[health.MANAGER],
                                 "analysisd_started": started_ok, "critical_errors": int(critical or 0),
                                 "passed": started_ok and int(critical or 0) == 0
                                           and counts[name] is not None and counts[name] == counts[health.MANAGER]})
        for index_name, meta in manifest["indices"].items():
            if not meta["documents"]:
                continue
            restored_index = f"restore-test-{target.name.lower()}-{index_name.replace('.', '')}"[:120]
            if meta["source"].startswith("wazuh-alerts"):
                # Alert documents need their own daily index mapping (the Wazuh template evolves).
                source = meta["source"]
                mapping = health.indexer(f"/{source}/_mapping")[source]["mappings"]
                health.indexer(f"/{restored_index}", method="PUT", timeout=60, payload={
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0,
                                 "index.mapping.total_fields.limit": 10000}, "mappings": mapping})
            body = []
            for line in gzip.decompress((work / f"indices/{index_name}.ndjson.gz").read_bytes()).decode().splitlines():
                doc = json.loads(line)
                body.append(json.dumps({"index": {"_index": restored_index, "_id": doc["_id"]}}))
                body.append(json.dumps(doc["_source"]))
            health.indexer("/_bulk?refresh=true", method="POST", body="\n".join(body) + "\n",
                           content_type="application/x-ndjson", timeout=120)
            _, documents, digest = export_index(restored_index)
            report["checks"].append({"check": f"restore {index_name}", "documents": documents,
                                     "expected_documents": meta["documents"],
                                     "passed": documents == meta["documents"] and digest == meta["content_sha256"]})
            health.indexer(f"/{restored_index}", method="DELETE", timeout=60)
    finally:
        subprocess.run([health.PODMAN, "rm", "-f", name], capture_output=True, timeout=120)
        subprocess.run([health.PODMAN, "unshare", "rm", "-rf", str(work)], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    report["rto_seconds"] = round(time.monotonic() - started, 1)
    report["passed"] = all(check["passed"] for check in report["checks"])
    return report


def retention():
    """Index retention is owned by scripts/retention.py (seven days); this prunes old backup sets."""
    import retention as index_retention
    index_retention.install()
    policies = {row["_id"] for row in health.indexer("/_plugins/_ism/policies?size=100")["policies"]}
    sets = sorted(path for path in STORE.iterdir() if path.is_dir()) if STORE.exists() else []
    pruned = []
    for old in sets[:-KEEP]:
        shutil.rmtree(old)
        pruned.append(old.name)
    return {"index_policies": sorted(policies), "backup_sets_kept": min(len(sets), KEEP),
            "backup_sets_pruned": pruned}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("create", "restore-test", "retention"))
    parser.add_argument("stamp", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    result = {"create": create, "restore-test": lambda: restore_test(args.stamp), "retention": retention}[args.command]()
    print(json.dumps(result, indent=1))
    return int(args.command == "restore-test" and not result["passed"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"{type(exc).__name__}: {exc}")
