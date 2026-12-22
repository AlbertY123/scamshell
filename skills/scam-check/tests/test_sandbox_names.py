"""Check the argument positions used by the OpenClaw OpenShell backend."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import named_openshell
import sandbox_name


class SandboxNames(unittest.TestCase):
    home = "/tmp/example home"
    chat = sandbox_name.computed_name(sandbox_name.scope_key("scamshell", home + "/workspace"))
    inbox = sandbox_name.computed_name(sandbox_name.scope_key("inbox_guard", home + "/workspace-inbox"))

    def translate(self, *args):
        return named_openshell.translate("/usr/bin/openshell", self.home, list(args))

    def test_creation_preserves_policy_and_command(self):
        for runtime, name in [(self.chat, "scamshell"), (self.inbox, "inbox-guard")]:
            rest = ["--policy", "/path to policy", "--no-auto-providers", "--", "echo", runtime]
            self.assertEqual(self.translate("sandbox", "create", "--name", runtime, *rest),
                             ["sandbox", "create", "--name", name, "--label",
                              "scamshell-runtime=" + runtime, *rest])

    @patch("sandbox_name.subprocess.run")
    def test_real_name_only_in_sandbox_position(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, json.dumps({
            "name": "inbox-guard", "labels": {"scamshell-runtime": self.inbox}}))
        prefix = ["--gateway", "test", "--workspace", "default"]
        for action in (["get"], ["delete"], ["ssh-config"], ["upload", "--no-git-ignore"], ["download"]):
            args = prefix + ["sandbox", *action]
            self.assertEqual(self.translate(*args, self.inbox, self.chat), args + ["inbox-guard", self.chat])
            self.assertEqual(run.call_args.args[0], ["/usr/bin/openshell", *prefix, "sandbox", "get",
                                                     "inbox-guard", "-o", "json"])

    @patch("sandbox_name.subprocess.run")
    def test_collision_and_gateway_failure_do_not_redirect(self, run):
        for result in (subprocess.CompletedProcess([], 0, '{"name":"scamshell","labels":{}}'),
                       subprocess.CompletedProcess([], 1, "", "gateway unavailable")):
            run.return_value = result
            with self.assertRaises(RuntimeError):
                self.translate("sandbox", "delete", self.chat)
        run.return_value = subprocess.CompletedProcess([], 1, "", "sandbox not found")
        self.assertEqual(self.translate("sandbox", "get", self.chat), ["sandbox", "get", self.chat])

    @patch("sandbox_name.subprocess.run")
    def test_other_agents_and_workspaces_pass_through(self, run):
        other = sandbox_name.computed_name(sandbox_name.scope_key("scamshell", "/tmp/other/workspace"))
        for args in (["sandbox", "get", other], ["sandbox", "create", "--help"],
                     ["sandbox", "exec", other, "--", "echo", self.chat], ["--version"]):
            self.assertEqual(self.translate(*args), args)
        run.assert_not_called()
