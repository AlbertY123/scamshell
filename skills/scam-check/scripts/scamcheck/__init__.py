"""ScamShell's deterministic scam checker.

Pure Python standard library. Runs offline by default; live reputation lookups are
opt-in and go only to the hosts allowed in openshell/policy.yaml and openshell/providers/.
"""
from __future__ import annotations

__version__ = "0.1.0"

from .core import check_email, check_text  # noqa: E402,F401
