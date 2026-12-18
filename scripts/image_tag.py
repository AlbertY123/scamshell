#!/usr/bin/env python3
"""The sandbox image's tag, and the folder Docker builds it from.

ScamShell bakes its checker scripts and playbooks into the sandbox image, under
/usr/local/lib/scamshell, owned by root and inside OpenShell's read-only /usr. So nothing the
agent runs in the sandbox can rewrite the checker it calls, the way it could rewrite the
writable skill copy under /sandbox.

The tag carries a hash of everything that goes into the image, so a changed checker gets a new
tag, OpenClaw sees the new `from`, and the sandboxes are recreated on the new image.

Usage:
  python3 scripts/image_tag.py REPO              prints scamshell-sandbox:<hash>
  python3 scripts/image_tag.py REPO --stage DIR  also copies the build folder into DIR
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys

NAME = "scamshell-sandbox"
# What the image holds, relative to the repo. Tests and caches stay out.
PARTS = ["skills/scam-check/scripts", "skills/inbox-sweep/scripts", "skills/playbooks"]
SKIP_DIRS = {"__pycache__", "tests", ".pytest_cache"}


def files(repo: str) -> list[tuple[str, str]]:
    """(path in the build folder, path on disk), sorted, for everything the image is built from."""
    out = [("Dockerfile", os.path.join(repo, "openshell", "sandbox", "Dockerfile"))]
    for part in PARTS:
        root = os.path.join(repo, part)
        for here, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for n in sorted(names):
                if n.endswith((".pyc", ".pyo")):
                    continue
                full = os.path.join(here, n)
                out.append((os.path.relpath(full, repo).replace(os.sep, "/"), full))
    return sorted(out)


def tag(repo: str) -> str:
    h = hashlib.sha256()
    for rel, full in files(repo):
        h.update(rel.encode("utf-8") + b"\0")
        with open(full, "rb") as fh:
            h.update(hashlib.sha256(fh.read()).digest())
    return f"{NAME}:{h.hexdigest()[:12]}"


def stage(repo: str, dest: str) -> None:
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    for rel, full in files(repo):
        target = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(full, target)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo")
    ap.add_argument("--stage", metavar="DIR")
    a = ap.parse_args(argv)
    if not os.path.isfile(os.path.join(a.repo, "openshell", "sandbox", "Dockerfile")):
        print("No openshell/sandbox/Dockerfile in that folder", file=sys.stderr)
        return 2
    if a.stage:
        stage(a.repo, a.stage)
    print(tag(a.repo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
