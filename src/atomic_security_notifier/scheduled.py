"""Run one security check and update the desktop notification."""

import html
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from . import state
from .advisories import describe
from .checker import CheckError, check

NOTIFICATIONS = "org.freedesktop.Notifications"
NOTIFICATIONS_PATH = "/org/freedesktop/Notifications"
NOTIFICATION_HELPER = "/usr/libexec/fedora-atomic-security-notifier-notify"


def notify(title, message):
    result = subprocess.run(
        ["notify-send", "--app-name=Atomic Security", "--icon=update-high", title, message],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Notification failed")


def notify_alert(title, message):
    unit = f"atomic-security-notification-{uuid.uuid4().hex}.service"
    with tempfile.TemporaryDirectory(prefix="atomic-security-notification-") as directory:
        id_path = Path(directory) / "id"
        subprocess.run(
            [
                "systemd-run",
                "--user",
                "--quiet",
                "--collect",
                f"--unit={unit}",
                "--property=PartOf=graphical-session.target",
                NOTIFICATION_HELPER,
                str(id_path),
                title,
                message,
            ],
            check=True,
            timeout=10,
        )
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    text = id_path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    text = ""
                if "\n" in text:
                    try:
                        notification_id = int(text.strip())
                    except ValueError as error:
                        raise RuntimeError("Notification server returned an invalid ID") from error
                    if not 0 < notification_id <= 0xFFFFFFFF:
                        raise RuntimeError("Notification server returned an invalid ID")
                    return notification_id
                time.sleep(0.05)
            raise RuntimeError("Notification did not start; check the system journal")
        except (OSError, ValueError, RuntimeError):
            subprocess.run(["systemctl", "--user", "stop", unit], check=True, timeout=10)
            raise


def notification_owner():
    def dbus_string(*arguments):
        result = subprocess.run(
            [
                "busctl",
                "--user",
                "call",
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                *arguments,
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        parts = shlex.split(result.stdout)
        if len(parts) != 2 or parts[0] != "s" or not parts[1]:
            raise RuntimeError("Could not identify the notification server")
        return parts[1]

    bus_id = dbus_string("GetId")
    owner = dbus_string("GetNameOwner", "s", NOTIFICATIONS)
    if not owner.startswith(":"):
        raise RuntimeError("Could not identify the notification server")
    return f"{bus_id}/{owner}"


def notification_body(details):
    text = html.escape(details)
    return re.sub(
        r"https://bodhi\.fedoraproject\.org/updates/[A-Za-z0-9._~%\-]+",
        lambda match: f'<a href="{match[0]}">{match[0]}</a>',
        text,
    )


def update_notification(current):
    previous_owner = current.get("notification_owner")
    previous_id = current.get("notification_id")
    if not current["alert"] and previous_id is None:
        return
    owner = notification_owner()
    existing_id = previous_id if previous_owner == owner else None
    if current["alert"]:
        notification_id = notify_alert(
            (
                "Earlier security alert (unverified)"
                if current["unknown"]
                else "Important security updates available"
            ),
            notification_body(current["details"]),
        )
        current["notification_owner"] = owner
        current["notification_id"] = notification_id
        state.write(current)
    if existing_id is not None:
        subprocess.run(
            [
                "busctl",
                "--user",
                "call",
                NOTIFICATIONS,
                NOTIFICATIONS_PATH,
                NOTIFICATIONS,
                "CloseNotification",
                "u",
                str(existing_id),
            ],
            check=True,
            timeout=10,
        )
    if not current["alert"]:
        current["notification_owner"] = None
        current["notification_id"] = None
        state.write(current)


def run():
    previous = state.read()
    previous["checking"] = True
    state.write(previous)
    error = None
    try:
        snapshot = check()
    except CheckError as exc:
        snapshot = None
        error = str(exc)

    current = previous.copy()
    current["checking"] = False
    if snapshot is not None and snapshot.metadata_available:
        current["alert"] = bool(snapshot.advisories)
        current["unknown"] = False
        current["details"] = describe(snapshot)
        current["alert_details"] = current["details"] if current["alert"] else ""
    else:
        current["unknown"] = True
        reason = error or (
            "The latest check did not provide advisory data; security status is unknown."
        )
        current["details"] = (
            f"{reason}\n\nEarlier alert:\n{current['alert_details']}"
            if current["alert"]
            else reason
        )
    state.write(current)
    update_notification(current)
    if error:
        notify("Security check failed", "Security status is unknown. Check the system journal.")
        print(error, file=sys.stderr)
        return 1
    if snapshot is not None and not snapshot.metadata_available and not snapshot.no_new_deployment:
        notify("Security status unknown", "The update check did not provide advisory information.")
    return 0


def main():
    try:
        return run()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Atomic Security check failed: {error}", file=sys.stderr)
        try:
            current = state.read()
            current["checking"] = False
            current["unknown"] = True
            current["details"] = (
                f"Security check failed: {error}\n\nEarlier alert:\n{current['alert_details']}"
                if current["alert"]
                else f"Security check failed: {error}"
            )
            state.write(current)
            update_notification(current)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as state_error:
            print(f"Could not update alert state: {state_error}", file=sys.stderr)
        try:
            notify("Security check failed", "Security status is unknown. Check the system journal.")
        except (OSError, RuntimeError, subprocess.SubprocessError) as notification_error:
            print(f"Could not notify: {notification_error}", file=sys.stderr)
        return 1


def recover():
    try:
        current = state.read()
        if current["checking"]:
            current["checking"] = False
            current["unknown"] = True
            message = "Security check was interrupted; security status is unknown."
            current["details"] = (
                f"{message}\n\nEarlier alert:\n{current['alert_details']}"
                if current["alert"]
                else message
            )
            state.write(current)
            update_notification(current)
            notify("Security check interrupted", "Security status is unknown.")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Could not recover security check: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
