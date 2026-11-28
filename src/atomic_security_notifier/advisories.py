"""Parse rpm-ostree's cached advisory information conservatively."""

from dataclasses import dataclass
from datetime import datetime
from urllib.parse import quote

SEVERITY = {0: "Unknown", 1: "Low", 2: "Moderate", 3: "Important", 4: "Critical"}


@dataclass(frozen=True)
class Advisory:
    identifier: str
    severity: str
    packages: tuple[str, ...]

    @property
    def url(self):
        if self.identifier.startswith("FEDORA-"):
            return "https://bodhi.fedoraproject.org/updates/" + quote(self.identifier, safe="")
        return None


@dataclass(frozen=True)
class Snapshot:
    advisories: tuple[Advisory, ...]
    update_version: str
    pending_version: str | None
    checked_at: datetime
    metadata_available: bool
    no_new_deployment: bool = False


def parse_status(status, checked_at):
    if not isinstance(status, dict):
        raise ValueError("rpm-ostree status is not a JSON object")  # noqa: TRY004
    deployments = status.get("deployments")
    if not isinstance(deployments, list) or not deployments:
        raise ValueError("rpm-ostree status does not contain deployments")
    if not all(isinstance(d, dict) for d in deployments):
        raise ValueError("invalid deployment data")
    booted = next((i for i, d in enumerate(deployments) if d.get("booted") is True), None)
    if booted is None:
        raise ValueError("rpm-ostree status does not identify the booted deployment")
    pending = deployments[0] if booted > 0 else None
    pending_version = str(pending.get("version", "unknown")) if pending else None
    update = status.get("cached-update")
    if update is None:
        return Snapshot((), "unknown", pending_version, checked_at, False)
    if not isinstance(update, dict):
        raise ValueError("invalid cached update")  # noqa: TRY004
    entries = update.get("advisories")
    if entries is None:
        return Snapshot(
            (), str(update.get("version", "unknown")), pending_version, checked_at, False
        )
    if not isinstance(entries, list):
        raise ValueError("invalid advisory list")  # noqa: TRY004

    selected = []
    for entry in entries:
        if (
            not isinstance(entry, list)
            or len(entry) < 4
            or not isinstance(entry[0], str)
            or type(entry[1]) is not int
            or type(entry[2]) is not int
            or not isinstance(entry[3], list)
            or not all(isinstance(package, str) for package in entry[3])
        ):
            raise ValueError("unexpected advisory metadata format")
        identifier, kind, severity, packages = entry[:4]
        if kind != 1:
            continue
        if severity not in SEVERITY:
            raise ValueError(f"unknown security advisory severity: {severity}")
        if severity >= 3:
            selected.append(Advisory(identifier, SEVERITY[severity], tuple(packages)))
    return Snapshot(
        tuple(selected),
        str(update.get("version", "unknown")),
        pending_version,
        checked_at,
        True,
    )


def describe(snapshot):
    lines = [f"Last successful check: {snapshot.checked_at.astimezone():%Y-%m-%d %H:%M %Z}"]
    if snapshot.pending_version:
        lines.append(
            f"OS deployment {snapshot.pending_version} is ready for reboot. "
            "Its advisory coverage has not been verified."
        )
    if not snapshot.no_new_deployment:
        if not snapshot.metadata_available:
            lines.append(
                "The last check did not provide an advisory list. An update may be available, "
                "but its security status is unknown."
            )
        elif not snapshot.advisories:
            lines.append("No Important or Critical advisories are listed in the cached metadata.")
        else:
            lines.append(f"Available update: {snapshot.update_version}")
            for advisory in snapshot.advisories:
                lines.append(f"\n{advisory.severity}: {advisory.identifier}")
                lines.extend(f"  {package}" for package in advisory.packages)
                if advisory.url:
                    lines.append(f"  {advisory.url}")
    lines.append(
        "\nAdvisory data may be incomplete. Flatpaks and third-party software may not be covered."
    )
    return "\n".join(lines)
