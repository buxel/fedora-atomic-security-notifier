import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from atomic_security_notifier import scheduled, state
from atomic_security_notifier.advisories import Advisory, Snapshot
from atomic_security_notifier.checker import CheckError


def snapshot(advisories=(), *, metadata_available=True, no_new_deployment=False):
    return Snapshot(
        advisories,
        "new",
        None,
        datetime(2026, 11, 28, tzinfo=UTC),
        metadata_available,
        no_new_deployment,
    )


def setup(monkeypatch, tmp_path):
    monkeypatch.setattr(state, "directory", lambda: tmp_path)
    notifications = []
    commands = []
    monkeypatch.setattr(scheduled, "notification_owner", lambda: ":1.17")

    def notify(title, message):
        notifications.append((title, message, {}))

    def notify_alert(title, message):
        notifications.append((title, message, {"critical": True}))
        return 41 + len(notifications)

    def run(command, **_kwargs):
        commands.append(command)
        return CompletedProcess(command, 0)

    monkeypatch.setattr(scheduled, "notify", notify)
    monkeypatch.setattr(scheduled, "notify_alert", notify_alert)
    monkeypatch.setattr(scheduled.subprocess, "run", run)
    return notifications, commands


def test_no_advisories_produce_no_notification(monkeypatch, tmp_path):
    notifications, _ = setup(monkeypatch, tmp_path)
    monkeypatch.setattr(scheduled, "check", lambda: snapshot())
    assert scheduled.run() == 0
    assert not state.read()["alert"]
    assert notifications == []


def test_alert_is_critical_with_details_and_renewed_on_next_check(monkeypatch, tmp_path):
    notifications, commands = setup(monkeypatch, tmp_path)
    alert = snapshot((Advisory("FEDORA-1", "Critical", ("kernel<test>",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    assert scheduled.run() == 0
    title, body, options = notifications[-1]
    assert title == "Important security updates available"
    assert options == {"critical": True}
    assert "Critical: FEDORA-1" in body
    assert "kernel&lt;test&gt;" in body
    assert '<a href="https://bodhi.fedoraproject.org/updates/FEDORA-1">' in body
    assert scheduled.run() == 0
    assert state.read()["notification_id"] == 43
    assert commands[-1][-3:] == ["CloseNotification", "u", "42"]


def test_unknown_and_failure_keep_alert_then_authoritative_clear_closes_it(monkeypatch, tmp_path):
    notifications, commands = setup(monkeypatch, tmp_path)
    alert = snapshot((Advisory("FEDORA-1", "Important", ("pkg",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    scheduled.run()
    monkeypatch.setattr(
        scheduled, "check", lambda: snapshot(metadata_available=False, no_new_deployment=True)
    )
    scheduled.run()
    assert state.read()["alert"] and state.read()["unknown"]
    assert notifications[-1][0] == "Earlier security alert (unverified)"
    assert "FEDORA-1" in notifications[-1][1]

    def failed():
        raise CheckError("network failed")

    monkeypatch.setattr(scheduled, "check", failed)
    assert scheduled.run() == 1
    assert state.read()["alert"] and "network failed" in state.read()["details"]
    assert notifications[-1][0] == "Security check failed"
    monkeypatch.setattr(scheduled, "check", lambda: snapshot())
    assert scheduled.run() == 0
    assert not state.read()["alert"]
    assert commands[-1][-3:] == ["CloseNotification", "u", "44"]
    assert state.read()["notification_id"] is None


def test_restarted_notification_server_does_not_replace_or_close_unrelated_ids(
    monkeypatch, tmp_path
):
    _, commands = setup(monkeypatch, tmp_path)
    alert = snapshot((Advisory("FEDORA-1", "Important", ("pkg",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    scheduled.run()
    monkeypatch.setattr(scheduled, "notification_owner", lambda: ":1.99")
    scheduled.run()
    assert state.read()["notification_id"] == 43
    assert not commands
    assert state.read()["notification_owner"] == ":1.99"
    monkeypatch.setattr(scheduled, "notification_owner", lambda: ":1.100")
    monkeypatch.setattr(scheduled, "check", lambda: snapshot())
    scheduled.run()
    assert not commands


def test_interrupted_check_reports_unknown_and_keeps_earlier_alert(monkeypatch, tmp_path):
    notifications, _ = setup(monkeypatch, tmp_path)
    alert = snapshot((Advisory("FEDORA-1", "Critical", ("pkg",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    scheduled.run()
    current = state.read()
    current["checking"] = True
    state.write(current)
    assert scheduled.recover() == 0
    current = state.read()
    assert current["alert"] and current["unknown"] and not current["checking"]
    assert "interrupted" in current["details"] and "FEDORA-1" in current["details"]
    assert notifications[-2][0] == "Earlier security alert (unverified)"
    assert notifications[-1][0] == "Security check interrupted"


def test_old_notification_history_does_not_suppress_first_alert(monkeypatch, tmp_path):
    notifications, _ = setup(monkeypatch, tmp_path)
    (tmp_path / "notified.json").write_text('["FEDORA-1"]', encoding="utf-8")
    alert = snapshot((Advisory("FEDORA-1", "Important", ("pkg",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    assert scheduled.run() == 0
    assert notifications[-1][2]["critical"]


def test_notification_server_identity_includes_bus_and_owner(monkeypatch):
    def run(command, **_kwargs):
        response = 's "bus-id"\n' if "GetId" in command else 's ":1.17"\n'
        return CompletedProcess(command, 0, stdout=response)

    monkeypatch.setattr(scheduled.subprocess, "run", run)
    assert scheduled.notification_owner() == "bus-id/:1.17"


def test_actionable_notification_returns_id_and_handles_invalid_id(monkeypatch):
    commands = []

    def run(command, **_kwargs):
        commands.append(command)
        if command[0] == "systemd-run":
            Path(command[-3]).write_text("42\n", encoding="utf-8")
        return CompletedProcess(command, 0)

    monkeypatch.setattr(scheduled.subprocess, "run", run)
    assert scheduled.notify_alert("Title", "Body") == 42
    assert scheduled.NOTIFICATION_HELPER in commands[0]
    assert commands[0][-2:] == ["Title", "Body"]

    def invalid(command, **_kwargs):
        commands.append(command)
        if command[0] == "systemd-run":
            Path(command[-3]).write_text("invalid\n", encoding="utf-8")
        return CompletedProcess(command, 0)

    monkeypatch.setattr(scheduled.subprocess, "run", invalid)
    with pytest.raises(RuntimeError, match="invalid ID"):
        scheduled.notify_alert("Title", "Body")
    assert commands[-1][0:3] == ["systemctl", "--user", "stop"]


def test_notification_failure_does_not_close_existing_alert(monkeypatch, tmp_path):
    _, commands = setup(monkeypatch, tmp_path)
    alert = snapshot((Advisory("FEDORA-1", "Critical", ("pkg",)),))
    monkeypatch.setattr(scheduled, "check", lambda: alert)
    scheduled.run()

    def failed(*_args, **_kwargs):
        raise RuntimeError("notification failed")

    monkeypatch.setattr(scheduled, "notify_alert", failed)
    with pytest.raises(RuntimeError, match="notification failed"):
        scheduled.run()
    assert not commands
    assert state.read()["alert"] and state.read()["notification_id"] == 42


@pytest.mark.parametrize("action", ["discover", ""])
def test_notification_helper_opens_discover_only_on_action(tmp_path, action):
    helper = (
        Path(__file__).resolve().parents[1] / "packaging/fedora-atomic-security-notifier-notify"
    )
    notify_command = tmp_path / "notify-send"
    notify_command.write_text(f'#!/bin/sh\nprintf "42\\n" >&3\nprintf "{action}\\n"\n')
    notify_command.chmod(0o755)
    discover_command = tmp_path / "systemd-run"
    discover_command.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$DISCOVER_ARGS"\n')
    discover_command.chmod(0o755)
    args_file = tmp_path / "discover-args"
    env = {**os.environ, "PATH": str(tmp_path), "DISCOVER_ARGS": str(args_file)}
    id_file = tmp_path / "id"
    subprocess.run(
        ["/bin/sh", str(helper), str(id_file), "Title", "Body"],
        env=env,
        check=True,
        timeout=10,
    )
    assert id_file.read_text() == "42\n"
    if action:
        assert args_file.read_text().splitlines() == [
            "--user",
            "--quiet",
            "--collect",
            "plasma-discover",
            "--mode",
            "update",
        ]
    else:
        assert not args_file.exists()
