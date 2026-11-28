import json
from subprocess import CompletedProcess, TimeoutExpired

import pytest

from atomic_security_notifier.checker import CheckError, check


def make_runner(check_result, data):
    def run(command, **_kwargs):
        if command[1] == "upgrade":
            return check_result
        return CompletedProcess(command, 0, stdout=json.dumps(data), stderr="")

    return run


def test_success_reads_available_update():
    runner = make_runner(
        CompletedProcess([], 0, stdout="", stderr=""),
        {"deployments": [{"booted": True}], "cached-update": {"advisories": []}},
    )
    assert check(runner).metadata_available


def test_unchanged_does_not_reuse_stale_cached_advisories():
    runner = make_runner(
        CompletedProcess([], 77, stdout="", stderr=""),
        {
            "deployments": [{"booted": True}],
            "cached-update": {"advisories": [["FEDORA-1", 1, 3, ["pkg"]]]},
        },
    )
    snapshot = check(runner)
    assert not snapshot.metadata_available
    assert not snapshot.advisories
    assert snapshot.no_new_deployment


def test_missing_advisories_when_update_reported_does_not_claim_no_update():
    runner = make_runner(
        CompletedProcess([], 0, stdout="", stderr=""),
        {"deployments": [{"booted": True}], "cached-update": {"version": "new"}},
    )
    snapshot = check(runner)
    assert not snapshot.metadata_available
    assert not snapshot.no_new_deployment


def test_refresh_failure_does_not_treat_stale_cache_as_success():
    runner = make_runner(
        CompletedProcess([], 1, stdout="", stderr="network error"),
        {"deployments": [{"booted": True}]},
    )
    with pytest.raises(CheckError, match="network error"):
        check(runner)


def test_timeout_is_reported():
    def runner(command, **_kwargs):
        raise TimeoutExpired(command, 300)

    with pytest.raises(CheckError, match="timed out"):
        check(runner)
