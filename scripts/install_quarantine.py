"""Run the fixed OpenShell relay as the current user. No TCP listener or API keys."""
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys


def install():
    home = Path.home()
    script = Path(__file__).resolve().with_name("quarantine.py")
    args = [sys.executable, "-I", str(script), "--serve"]
    openshell = shutil.which("openshell")
    if not openshell:
        raise SystemExit("OpenShell is missing")
    env = {"PATH": f"{Path(openshell).parent}:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin",
           "SCAMSHELL_HOME": os.environ.get("SCAMSHELL_HOME", str(home / ".scamshell"))}
    import named_openshell
    named_openshell.install(openshell, env["SCAMSHELL_HOME"])
    if sys.platform == "darwin":
        label = "org.scamshell.quarantine"
        unit = home / "Library/LaunchAgents" / (label + ".plist")
        unit.parent.mkdir(exist_ok=True, parents=True)
        unit.write_bytes(plistlib.dumps(dict(Label=label, ProgramArguments=args, RunAtLoad=True,
                                              KeepAlive=True, EnvironmentVariables=env)))
        domain = f"gui/{os.getuid()}"
        subprocess.run(["launchctl", "bootout", domain + "/" + label], capture_output=True)
        subprocess.run(["launchctl", "bootstrap", domain, str(unit)], check=True)
    else:
        def quote(s):
            if any(c in s for c in "\r\n"):
                raise ValueError("Unexpected newline in service path")
            return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'

        unit = home / ".config/systemd/user/scamshell-quarantine.service"
        unit.parent.mkdir(exist_ok=True, parents=True)
        # OpenShell starts after default.target, which waits for this relay.
        # Start in parallel and let serve() retry until the gateway is ready.
        unit.write_text("[Unit]\nDescription=ScamShell OpenShell quarantine relay\n"
                        "Wants=openshell-gateway.service\n"
                        "[Service]\nUMask=0077\nNoNewPrivileges=yes\nRestart=on-failure\nRestartSec=5\n"
                        + "".join("Environment=" + quote(k + "=" + v) + "\n" for k, v in env.items())
                        + "ExecStart=" + " ".join(quote(a.replace("$", "$$")) for a in args)
                        + "\n[Install]\nWantedBy=default.target\n")
        for cmd in (["daemon-reload"], ["enable", unit.name], ["restart", unit.name]):
            subprocess.run(["systemctl", "--user", *cmd], check=True)
    print("ScamShell quarantine relay installed")


if __name__ == "__main__":
    install()
