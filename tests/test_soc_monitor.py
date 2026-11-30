import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import soc_monitor as monitor


class MonitorTests(unittest.TestCase):
    def test_missing_manager_rule_output_reports_critical(self):
        for returncode in (0, 255):
            with self.subTest(returncode=returncode), patch.object(
                monitor, "run", return_value=subprocess.CompletedProcess([], returncode, "", "")
            ):
                rows, metrics = monitor.ruleset()
                self.assertEqual(rows[0]["status"], "critical")
                self.assertEqual(metrics, {})

    def test_backend_outage_preserves_local_summary(self):
        failure = subprocess.CompletedProcess([], 255, "", "")
        with TemporaryDirectory() as directory:
            spool = Path(directory) / "health.jsonl"
            with (
                patch.object(monitor, "EVENTS", spool),
                patch.object(monitor, "run", return_value=failure),
                patch.object(monitor.health, "api", side_effect=RuntimeError("manager down")),
                patch.object(monitor.health, "indexer", side_effect=RuntimeError("indexer down")),
                patch.object(sys, "argv", ["soc_monitor.py", "run"]),
                contextlib.redirect_stdout(io.StringIO()) as stdout,
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                self.assertEqual(monitor.main(), 1)
            events = [json.loads(line)["soc_health"] for line in spool.read_text().splitlines()]
        self.assertEqual(events[0]["event"], "summary")
        self.assertGreater(events[0]["critical"], 0)
        self.assertIn("ruleset integrity", stdout.getvalue())
        self.assertIn("Health metrics could not be indexed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
