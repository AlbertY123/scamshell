"""Regression checks for the read-only OpenShell access summary."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import sandbox_map


class PolicySummary(unittest.TestCase):
    def render(self, result, provider_result=(0, "")):
        output = io.StringIO()
        with patch.object(sys, "argv", ["sandbox_map.py", "--agent", "scamshell"]), \
             patch.object(sandbox_map, "find_sandbox", return_value="scamshell"), \
             patch.object(sandbox_map, "run", side_effect=[result, provider_result]), \
             redirect_stdout(output):
            sandbox_map.main()
        return output.getvalue()

    def test_empty_network_policy(self):
        for policy in ({"version": 1}, {"version": 1, "network_policies": {}}):
            result = (0, json.dumps({"status": "effective", "policy": policy}))
            self.assertIn("no network endpoints configured", self.render(result))
            self.assertIn("could not be verified", self.render(result, (1, "error")))

    def test_unavailable_or_unknown_policy(self):
        for result in [(1, "error"), (0, "invalid"), (0, "{}"),
                       (0, '{"status":"pending","policy":{"version":1}}')]:
            text = self.render(result)
            self.assertIn("could not be verified", text)
            self.assertNotIn("no route at all", text)

    def test_derived_hosts(self):
        rules = {"mail": {"endpoints": [{"host": "gmail.googleapis.com"}] * 2}}
        policy = {"version": 1, "network_policies": rules}
        data = json.dumps({"status": "effective", "policy": policy})
        with patch.object(sandbox_map, "run", return_value=(0, data)):
            self.assertEqual(sandbox_map.hosts("inbox-guard"), ["gmail.googleapis.com"])
