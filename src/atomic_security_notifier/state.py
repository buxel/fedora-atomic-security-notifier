"""Persistent state for the scheduled checker."""

import json
import os
from pathlib import Path


def directory():
    root = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(root) / "fedora-atomic-security-notifier"


def read():
    path = directory() / "status.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {
            "alert": False,
            "checking": False,
            "unknown": False,
            "details": "No successful check has completed yet.",
            "alert_details": "",
        }
    if (
        not isinstance(data, dict)
        or not all(type(data.get(key)) is bool for key in ("alert", "checking", "unknown"))
        or not all(isinstance(data.get(key), str) for key in ("details", "alert_details"))
        or (
            data.get("notification_owner") is not None
            and not isinstance(data["notification_owner"], str)
        )
        or (
            data.get("notification_id") is not None
            and (
                type(data["notification_id"]) is not int
                or not 0 < data["notification_id"] <= 0xFFFFFFFF
            )
        )
        or ((data.get("notification_owner") is None) != (data.get("notification_id") is None))
    ):
        raise ValueError(f"Invalid notifier state: {path}")
    return data


def write(data):
    root = directory()
    root.mkdir(parents=True, exist_ok=True)
    temporary = root / "status.json.tmp"
    temporary.write_text(json.dumps(data) + "\n", encoding="utf-8")
    temporary.replace(root / "status.json")
