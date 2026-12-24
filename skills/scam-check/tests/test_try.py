"""`./scamshell try` is the first thing people run, so mistakes get a plain answer, not a traceback."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]


def run(*args, cwd=ROOT, stdin=""):
    r = subprocess.run([str(ROOT / "scamshell"), "try", *args], cwd=cwd, input=stdin, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


class Try(unittest.TestCase):
    def test_demo_email_works_from_any_folder(self):
        with tempfile.TemporaryDirectory() as d:
            for cwd in (ROOT, d):
                code, out = run("--eml", "demo/emails/poisoned-parcel.eml", cwd=cwd)
                self.assertEqual(code, 0, out)
                self.assertIn("🔴 Likely scam", out)

    def test_missing_email_file_is_explained(self):
        for args in (["--eml"], ["--eml", "nope.eml"], ["--eml", "demo"]):
            code, out = run(*args)
            self.assertEqual(code, 1)
            self.assertIn("Can't open the email file", out)
            self.assertNotIn("Traceback", out)

    def test_empty_message_is_not_called_safe(self):
        for args, stdin in (([""], ""), ([], "\n")):
            code, out = run(*args, stdin=stdin)
            self.assertEqual(code, 1)
            self.assertNotIn("🟢", out)

    def test_message_can_start_with_a_dash(self):
        code, out = run("-50% off today only, pay with a gift card")
        self.assertEqual(code, 0, out)
        self.assertIn("rules score", out)


if __name__ == "__main__":
    unittest.main()
