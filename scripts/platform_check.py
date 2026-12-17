#!/usr/bin/env python3
"""Check whether this computer can run ScamShell's OpenShell sandbox.

Prints one JSON object (with --json) or KEY=VALUE lines for the shell to read:

  PLATFORM   mac | linux | wsl2 | wsl1 | other
  ARCH       x86_64 | arm64 | ...
  LANDLOCK   the Landlock ABI version the kernel supports, or 0 if none
  KERNEL     the kernel release
  REPO_ON_WINDOWS_DRIVE  1 if the repo sits on a Windows drive under /mnt/ (WSL)
  DOCKER_DESKTOP         1 if Docker reports itself as Docker Desktop

Nothing here touches the network.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import subprocess
import sys

# landlock_create_ruleset is syscall 444 on x86_64 and arm64 (the generic table).
_SYS_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_CREATE_RULESET_VERSION = 1


def landlock_abi() -> int:
    """Ask the kernel which Landlock ABI it supports. 0 means Landlock is unavailable."""
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "aarch64", "arm64"):
        return 0
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        ver = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                           ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    if ver < 0:
        # ENOSYS: kernel too old; EOPNOTSUPP: built in but switched off at boot.
        _ = ctypes.get_errno() in (errno.ENOSYS, errno.EOPNOTSUPP)
        return 0
    return int(ver)


def detect_platform() -> str:
    if sys.platform == "darwin":
        return "mac"
    if sys.platform != "linux":
        return "other"
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as fh:
            version = fh.read().lower()
    except OSError:
        version = ""
    if "microsoft" in version or "wsl" in version:
        # WSL2 runs a real Linux kernel ("...-microsoft-standard-WSL2"); WSL1 translates syscalls.
        return "wsl2" if ("wsl2" in version or os.path.exists("/run/WSL")
                          or os.environ.get("WSL_INTEROP")) else "wsl1"
    return "linux"


def docker_desktop() -> bool:
    try:
        res = subprocess.run(["docker", "info", "--format", "{{.OperatingSystem}}"],
                             capture_output=True, text=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        return False
    # A failed `docker info` can still print text, so only trust a clean answer.
    return res.returncode == 0 and "docker desktop" in res.stdout.lower()


def main() -> int:
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    plat = detect_platform()
    arch = platform.machine().replace("aarch64", "arm64")
    info = {
        "PLATFORM": plat,
        "ARCH": arch,
        "KERNEL": platform.release(),
        "LANDLOCK": landlock_abi() if plat in ("linux", "wsl2") else 0,
        "REPO_ON_WINDOWS_DRIVE": int(plat.startswith("wsl") and repo.startswith("/mnt/")),
        "DOCKER_DESKTOP": int(docker_desktop()),
    }
    if "--json" in sys.argv:
        print(json.dumps(info))
    else:
        for k, v in info.items():
            print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
