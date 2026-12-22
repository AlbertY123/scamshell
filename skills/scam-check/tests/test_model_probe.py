"""Setup distinguishes an offline-only OpenClaw probe from rejected credentials."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
OFFLINE = {"ok": False, "error": {"message": "Cannot admit models status --probe for model credentials in state root /test: This operation requires exclusive offline state ownership."}}
OK = {"auth": {"probes": {"results": [{"provider": "openai", "status": "ok"}]}}}
DENIED = {"auth": {"probes": {"results": [{"provider": "openai", "status": "auth", "error": "invalid key"}]}}}


class ModelProbe(unittest.TestCase):
    def wizard(self, first, second=OK):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home / "first").write_text(json.dumps(first))
            (home / "second").write_text(json.dumps(second))
            # Source the CLI definitions only. No model calls or service changes.
            cli = (ROOT / "scamshell").read_text().rsplit('main "$@"', 1)[0]
            (home / 'test.sh').write_text(cli + r"""
leftover_bad_model() { :; }
model_status() { echo "ready openai/test"; }
all_agents_ready() { :; }
interactive() { return 1; }
sleep() { :; }
wait_gateway() { return 0; }
run_t() {
  shift
  case "$*" in
    "openclaw models status --probe "*)
      echo probe >>"$HOME/events"
      if [ -f "$HOME/offline" ]; then cat "$HOME/second"; else cat "$HOME/first"; fi
      return 1 ;;
    "openclaw gateway stop --force") echo stop >>"$HOME/events"; touch "$HOME/offline" ;;
    "openclaw sandbox recreate "*) return 0 ;;
    "openclaw gateway start") echo start >>"$HOME/events" ;;
    *) echo unexpected >>"$HOME/events"; return 1 ;;
  esac
}
cmd_model --in-setup || exit 2
restart_gateway || exit 3
""")
            p = subprocess.run(["bash", str(home / "test.sh")], text=True, capture_output=True, timeout=10,
                               env={"HOME": d, "PATH": os.environ["PATH"]})
            return p.returncode, p.stdout + p.stderr, (home / "events").read_text().splitlines()

    def test_deferred_probe(self):
        rc, out, events = self.wizard(OFFLINE)
        self.assertEqual(rc, 0, out)
        self.assertEqual(events, ["probe", "stop", "probe", "start"])
        self.assertIn("answered a test question", out)
        self.assertNotIn("Pick again", out)

    def test_rejection_still_restarts_gateway(self):
        rc, out, events = self.wizard(OFFLINE, DENIED)
        self.assertEqual(rc, 3, out)
        self.assertEqual(events[-1], "start")
        self.assertNotIn("answered a test question", out)

    def test_real_error_is_not_deferred(self):
        for err in [DENIED, {"error": {"message": "unrelated error"}}]:
            rc, out, events = self.wizard(err)
            self.assertEqual(rc, 2, out)
            self.assertEqual(events, ["probe"])

    def test_no_second_probe_when_first_works(self):
        rc, out, events = self.wizard(OK)
        self.assertEqual(rc, 0, out)
        self.assertEqual(events, ["probe", "stop", "start"])

    def test_no_false_success_when_still_locked(self):
        rc, out, events = self.wizard(OFFLINE, OFFLINE)
        self.assertEqual(rc, 0, out)
        self.assertEqual(events[-1], "start")
        self.assertIn("did not run", out)
        self.assertNotIn("answered a test question", out)

