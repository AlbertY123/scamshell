"""Things setup must get right on a computer that has never run OpenClaw."""
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = (ROOT / "scamshell").read_text(encoding="utf-8")


class Setup(unittest.TestCase):
    def test_missing_ssh_stops_setup(self):
        # Without ssh OpenClaw starts the sandbox but every tool call in it fails.
        self.assertRegex(SCRIPT, r"have ssh \|\| \{ fatal")

    def test_empty_model_list_is_not_a_wrong_name(self):
        # Before a key is saved OpenClaw answers {"count": 0, "models": []}.
        self.assertIn("""grep -q '"key"' "$LOG/models.json\"""", SCRIPT)

    def test_model_set_but_out_of_time_is_not_a_failure(self):
        step = re.search(r"  run_t 300 openclaw models set .*?return 1; \}\n", SCRIPT, flags=re.S).group(0)
        for said, code in (("Default model: openai/x", 0), ("", 1)):
            script = f"""LOG=$(mktemp -d); model=openai/x; bad() {{ :; }}; show_log() {{ :; }}
run_t() {{ echo "{said}"; return 124; }}
step() {{\n{step}}}
step; rc=$?; rm -r "$LOG"; exit $rc"""
            self.assertEqual(subprocess.run(["bash", "-c", script]).returncode, code, said)


if __name__ == "__main__":
    unittest.main()
