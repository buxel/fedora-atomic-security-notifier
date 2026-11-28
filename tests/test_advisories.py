from dataclasses import replace
from datetime import UTC, datetime

import pytest

from atomic_security_notifier.advisories import describe, parse_status

NOW = datetime(2026, 11, 28, tzinfo=UTC)


def status(entries, pending=False):
    deployments = [{"booted": True, "version": "old"}]
    if pending:
        deployments.insert(0, {"booted": False, "version": "new"})
    return {
        "deployments": deployments,
        "cached-update": {"version": "new", "advisories": entries},
    }


def test_selects_important_and_critical_security_advisories():
    snapshot = parse_status(
        status(
            [
                ["FEDORA-1", 1, 3, ["firefox-2"]],
                ["FEDORA-2", 1, 4, ["kernel-2"]],
                ["FEDORA-3", 1, 2, ["other"]],
                ["FEDORA-4", 2, 4, ["not-security"]],
            ]
        ),
        NOW,
    )
    assert [a.identifier for a in snapshot.advisories] == ["FEDORA-1", "FEDORA-2"]
    assert [a.severity for a in snapshot.advisories] == ["Important", "Critical"]
    assert snapshot.advisories[0].packages == ("firefox-2",)
    assert snapshot.advisories[0].url == "https://bodhi.fedoraproject.org/updates/FEDORA-1"


def test_unknown_metadata_is_not_reported_as_safe():
    snapshot = parse_status({"deployments": [{"booted": True}]}, NOW)
    assert not snapshot.metadata_available
    assert "security status is unknown" in describe(snapshot)
    assert "An update may be available" in describe(snapshot)


def test_no_new_deployment_omits_redundant_explanation():
    snapshot = parse_status({"deployments": [{"booted": True}]}, NOW)
    text = describe(replace(snapshot, no_new_deployment=True))
    assert "reported no newer deployment" not in text
    assert "No advisory list was provided" not in text
    assert "Advisory data may be incomplete" in text


def test_pending_deployment_is_not_claimed_to_contain_fixes():
    snapshot = parse_status(status([["FEDORA-1", 1, 3, ["pkg"]]], pending=True), NOW)
    assert snapshot.pending_version == "new"
    assert "coverage has not been verified" in describe(snapshot)


def test_third_party_advisory_does_not_get_a_fedora_link():
    snapshot = parse_status(status([["OTHER-1", 1, 3, ["pkg"]]]), NOW)
    assert snapshot.advisories[0].url is None


@pytest.mark.parametrize(
    "bad",
    [
        {"deployments": []},
        {"deployments": [{"booted": False}]},
        status([["broken"]]),
        status([["unknown", 1, 42, []]]),
        status([["invalid-packages", 1, 3, [None]]]),
    ],
)
def test_invalid_metadata_is_an_error(bad):
    with pytest.raises(ValueError):
        parse_status(bad, NOW)
