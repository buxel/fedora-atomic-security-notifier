"""Refresh update information without installing updates."""

import json
import subprocess
from dataclasses import replace
from datetime import UTC, datetime

from .advisories import parse_status


class CheckError(Exception):
    pass


def check(runner=subprocess.run):
    try:
        refresh = runner(
            ["rpm-ostree", "upgrade", "--check"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if refresh.returncode not in (0, 77):
            message = refresh.stderr.strip() or refresh.stdout.strip() or "unknown error"
            raise CheckError(f"Update check failed: {message[-2000:]}")
        result = runner(
            ["rpm-ostree", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode:
            raise CheckError(f"Could not read rpm-ostree status: {result.stderr.strip()}")
        status = json.loads(result.stdout)
        if refresh.returncode == 77 and isinstance(status, dict):
            # A previous cached update is not evidence of a currently available update.
            status.pop("cached-update", None)
        snapshot = parse_status(status, datetime.now(UTC))
        return replace(snapshot, no_new_deployment=True) if refresh.returncode == 77 else snapshot
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise CheckError(f"Could not check advisories: {error}") from error
