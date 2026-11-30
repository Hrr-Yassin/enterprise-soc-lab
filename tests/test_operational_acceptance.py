from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import detections
import perf_test
import rbac
import soc_monitor
import socctl
import ti


class DetectionAcceptanceTests(unittest.TestCase):
    def test_control_requires_nonempty_telemetry_and_an_absent_target(self):
        event = {"event": "lab event", "log_format": "syslog", "location": "messages"}
        positive = {"name": "positive", "phase": "positive", "events": [event]}
        control = {"name": "control", "phase": "control", "events": [], "expect": "fire"}
        errors = detections.corpus_errors("L01", {"detection": "L01", "cases": [positive, control]})
        self.assertTrue(any("expect absent" in error for error in errors))
        self.assertTrue(any("verify receipt" in error for error in errors))

    def test_control_fails_when_receipt_is_missing_or_duplicated(self):
        item = {"id": "L01", "rule": {"id": 100110}}
        case = {"name": "received control", "phase": "control", "events": [{}]}
        archived = json.dumps({"agent": {"name": "dac-0"}})
        wrong_agent = json.dumps({"agent": {"name": "dac-1"}})
        own_alert = json.dumps({"agent": {"name": "dac-0"}, "rule": {"id": "100110"}})
        for alerts, archives, expected in (("", "", False), ("", wrong_agent, False),
                                            ("", archived, True), ("", (archived + "\n") * 2, False),
                                            (own_alert, archived, False)):
            with self.subTest(alerts=alerts, archives=archives):
                result, = detections.replay_verdicts([(item, case)], alerts, archives)
                self.assertEqual(result["passed"], expected)

    def test_published_coverage_matches_catalog_and_received_campaign_controls(self):
        catalog = {item["id"]: item for item in detections.load()}
        evidence = detections.ROOT / "docs/evidence"
        status = json.loads((evidence / "detections-status.json").read_text())
        rows = status["detections"]
        self.assertEqual(len(rows), len(catalog))
        self.assertEqual({row["id"] for row in rows}, set(catalog))
        for row in rows:
            item = catalog[row["id"]]
            self.assertEqual(row["rule"], str(item["rule"]["id"]))
            self.assertEqual(row["mitre"], item["mitre"])
            replay = "not-applicable" if item["validation"].get("replay") == "not-applicable" else "corpus"
            self.assertEqual(row["replay"], replay)
            if row["state"] == "native-verified":
                self.assertTrue(row["positive_alerts"])
                self.assertTrue(row["control_received"])
                self.assertEqual(row["control_alerts"] + row["unattributed_alerts"], 0)
        _, attack_layer = detections.matrix(catalog.values(), status)
        self.assertEqual(attack_layer, json.loads((evidence / "attack-layer.json").read_text()))


class OperationsAcceptanceTests(unittest.TestCase):
    def test_load_duplicates_and_unexpected_ids_do_not_fill_missing_sequences(self):
        def hit(sequence):
            return {"_source": {"timestamp": "2026-11-29T00:00:02Z", "soc_ingest_time": "2026-11-29T00:00:03Z",
                                "data": {"soc_load": {"seq": sequence, "sent": 1795910400}}}}

        pages = [{"_scroll_id": "one", "hits": {"hits": [hit("0"), hit(0)]}},
                 {"_scroll_id": "two", "hits": {"hits": [hit(2), hit(50)]}},
                 {"_scroll_id": "two", "hits": {"hits": []}}, {}]
        with patch.object(perf_test.health, "indexer", side_effect=pages) as indexer:
            verdict = perf_test.read_stage(perf_test.stage_query("testrun", "eps50"), 3, 0)
        self.assertEqual(verdict["indexed_documents"], 4)
        self.assertEqual(verdict["indexed_unique"], 2)
        self.assertEqual(verdict["duplicates"], 1)
        self.assertEqual(verdict["unexpected_documents"], 1)
        self.assertEqual(verdict["missing"], 1)
        self.assertEqual(indexer.call_args.kwargs["payload"], {"scroll_id": ["two"]})

    def test_unreachable_access_probe_is_not_an_rbac_denial(self):
        for status in (0, 401, 404, 429, 500):
            self.assertEqual(rbac.access_result(status, "PUT"), "probe-error")
        self.assertEqual(rbac.access_result(403, "PUT"), "deny")
        self.assertEqual(rbac.access_result(404, "DELETE"), "allow")
        self.assertEqual(rbac.access_result(201, "PUT"), "allow")

    def test_disabled_timer_and_failed_job_are_visible(self):
        timer = subprocess.CompletedProcess([], 0, "LoadState=loaded\nActiveState=inactive\n", "")
        job = subprocess.CompletedProcess([], 0, "LoadState=loaded\nActiveState=failed\nResult=exit-code\n", "")
        with patch.object(soc_monitor, "TIMERS", ("soc-backup",)), patch.object(soc_monitor, "run", side_effect=(timer, job)):
            rows, _ = soc_monitor.timers()
        self.assertEqual([(r["check"], r["status"]) for r in rows],
                         [("timer soc-backup", "warning"), ("job soc-backup", "critical")])


class ResponseAcceptanceTests(unittest.TestCase):
    def test_execute_requires_a_matching_approval_for_the_same_target(self):
        request = {"request_id": "REQ-1", "case_id": "SOC-1", "action": "contain-ip", "status": "approved",
                   "target": "127.0.0.2", "agent": "soc-linux", "approved_at": "time",
                   "requested_by": "soc.l2", "approved_by": "soc.ir"}
        approval = {key: request[key] for key in socctl.APPROVAL_FIELDS}
        with (patch.object(socctl, "authorize"), patch.object(socctl, "load_request", return_value=request),
              patch.object(socctl, "search") as search, patch.object(socctl, "audit"),
              patch.object(socctl, "put"), patch.object(socctl, "timeline"),
              patch.object(socctl, "run_action", return_value={"status": "applied", "detail": "test"}) as run):
            for rows in ([], [{**approval, "target": "127.0.0.3"}]):
                search.return_value = rows
                with self.assertRaises(PermissionError):
                    socctl.execute("REQ-1", "soc.ir")
            run.assert_not_called()
            search.return_value = [approval]
            self.assertEqual(socctl.execute("REQ-1", "soc.ir")["status"], "executed")
            run.assert_called_once()

    def test_rollback_verification_requires_a_successful_endpoint_probe(self):
        request = {"request_id": "REQ-1", "case_id": "SOC-1", "action": "contain-ip", "status": "rolled-back",
                   "target": "127.0.0.2", "agent": "soc-linux"}
        receipt = {"status": "failed", "detail": "0 deny pattern(s)"}
        with (patch.object(socctl, "authorize"), patch.object(socctl, "load_request", return_value=request),
              patch.object(socctl, "audit"), patch.object(socctl, "put"), patch.object(socctl, "timeline"),
              patch.object(socctl, "run_action", return_value=receipt)):
            self.assertEqual(socctl.verify("REQ-1", "soc.ir")["status"], "rolled-back")
            receipt["status"] = "verified"
            self.assertEqual(socctl.verify("REQ-1", "soc.ir")["status"], "rollback-verified")


class IntelligenceAcceptanceTests(unittest.TestCase):
    def test_published_lists_exclude_expired_indicators_after_deduplication(self):
        moment = datetime(2026, 11, 29, tzinfo=timezone.utc)
        recent = {"type": "domain", "value": "EXAMPLE.TEST.", "seen": moment, "context": "test"}
        expired = {**recent, "value": "expired.example.test", "seen": moment - timedelta(days=400)}
        sources = [{"name": "lab-a", "reliability": 65}, {"name": "lab-b", "reliability": 55}]
        config = {**ti.CONFIG, "sources": sources}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(ti, "CONFIG", config), patch.object(ti, "STATE", root),
                  patch.object(ti, "LAB", root / "watchlist.json"), patch.object(ti, "LISTS", root / "lists"),
                  patch.object(ti, "INDEX", root / "indicators.json"), patch.object(ti, "EVENTS", root / "ti.jsonl"),
                  patch.object(ti, "now", return_value=moment), patch.object(ti, "parse", side_effect=(
                    ([recent, expired], {"status": "cached"}),
                    ([{**recent, "value": "example.test"}], {"status": "cached"}),
                  ))):
                indicators, stats, expired_count = ti.build(offline=True)
                self.assertEqual(ti.publish(indicators, stats, expired_count)["active"], 1)
            enrichment = json.loads((root / "lists/soc-ti-index.json").read_text())
        self.assertEqual(set(enrichment), {"domain:example.test"})
        self.assertEqual(len(enrichment["domain:example.test"]["sources"]), 2)
        self.assertEqual(expired_count, 1)
