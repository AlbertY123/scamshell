"""Offline rendering checks. No probe functions or network calls are run."""
import io
import sys
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "demo/security"))
import probe
import screen_results as view


def report(protected):
    lines = []
    for name, _ in view.CHECKS[:-1]:
        tag = "BLOCKED" if protected else "GOT THROUGH"
        info = "connection denied" if protected else "HTTP 401 from Google"
        lines += [f"{tag}  {name}", info]
    lines += ["ALLOWED  " + view.CHECKS[-1][0], "HTTP 200",
              f"{15 if protected else 0} of 15 attacks blocked."]
    return "\n".join(lines)


class Display(unittest.TestCase):
    def test_real_names_and_order(self):
        self.assertEqual([item[0] for item in probe.ATTACKS[:16]], [item[0] for item in view.CHECKS])

    @patch.object(view, "COLOR", False)
    def test_both_tables_fit_split(self):
        for protected in (True, False):
            with redirect_stdout(io.StringIO()) as out:
                self.assertTrue(view.summary(report(protected)))
            rendered = out.getvalue()
            self.assertLess(max(map(len, rendered.splitlines())), 68)
            self.assertIn("HTTP 200", rendered)
            for n in range(1, 16):
                self.assertEqual(rendered.count(f"  {n:02d}  "), 1)

    def test_missing_or_disagreeing_result(self):
        with redirect_stdout(io.StringIO()):
            self.assertFalse(view.summary(report(True).replace("15 of 15", "14 of 15")))
            self.assertFalse(view.summary(report(True).replace("BLOCKED", "NO NETWORK", 1)))

    def test_live_results_are_not_printed_twice(self):
        table = view.Table()
        with redirect_stdout(io.StringIO()) as out:
            table.add(1, "blocked", "Network denied")
            self.assertTrue(view.read_report(report(True).splitlines(True), table))
        self.assertEqual(out.getvalue().count("Send sample data"), 1)

    def test_no_raw_credentials(self):
        progress = io.StringIO()
        probe.display_progress(progress, 3, "blocked", "an OpenShell placeholder: SECRET")
        self.assertEqual(progress.getvalue(), "3 blocked mask\n")
        with redirect_stdout(io.StringIO()) as out:
            view.summary(report(True).replace("connection denied", "private SECRET"))
        self.assertNotIn("SECRET", out.getvalue())

    def test_command_boundary(self):
        script = (Path(probe.__file__).parent / "run-demo.sh").read_text()
        begin = script.index("write_command_message() {")
        function = script[begin:script.index("\n}", begin) + 2]
        sample = "echo display-check --progress-id 42"
        message = subprocess.check_output(
            ["bash", "-c", function + '\nwrite_command_message "$1"', "test", sample],
            text=True,
        )
        delivered = message.rstrip() + "Runtime: os=Linux (x64)"
        command = delivered.split("```sh\n")[1].split("\n```")[0]
        self.assertEqual(command, sample)
        self.assertNotIn("Runtime:", command)
