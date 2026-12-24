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

    def test_carer_question_reads_properly(self):
        ask = re.search(r"^consent_question\(\) \{.*?^\}\n", SCRIPT, flags=re.S | re.M).group(0)
        for who, want in (("you", "You decide what Sam sees."), ("Mum", "Mum decides what Sam sees.")):
            script = f'say() {{ echo "$*"; }}; yes_no() {{ echo "$1"; return 1; }}; B=; N=\n{ask}consent_question {who} Sam'
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertIn(want, r.stdout)
            self.assertNotIn("you's", r.stdout)
            self.assertNotIn("Has you", r.stdout)
            self.assertEqual(r.returncode, 1)  # no is still no

    def test_carer_is_only_linked_after_a_yes(self):
        ask = re.search(r"^consent_question\(\) \{.*?^\}\n", SCRIPT, flags=re.S | re.M).group(0)
        script = f'say() {{ :; }}; yes_no() {{ return 0; }}; B=; N=\n{ask}consent_question you Sam'
        self.assertEqual(subprocess.run(["bash", "-c", script]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
