# Fedora Atomic Security Notifier

A KDE notifier for Important and Critical rpm-ostree security advisories.
Checks are independent of Discover and do not install updates or reboot the computer.

Checks run briefly on login and then every 24 hours. No notifier process remains
running when there is no alert. When advisories are found, a critical notification
shows affected packages, Fedora advisory links, the check time and whether an OS
deployment is pending. A pending deployment is **not proof** that it contains the
listed fixes.
The notification includes an **Open Discover** button and stays visible until
dismissed, subject to KDE settings. A small notification helper runs while the
alert is actionable and exits when it is dismissed. A new notification is issued
on a subsequent check if the alert is still present.
If a later check fails or has no advisory metadata, the earlier alert is retained
and marked unverified. An authoritative advisory list without Important or Critical
items clears the alert.

To check immediately without installing updates, run:

```sh
systemctl --user start fedora-atomic-security-notifier-check.service
```

## Limitations

- Fedora Kinoite with Plasma is the initial target. Checks run on login and every
  24 hours while logged in. Update checks may take time or fail if another transaction
  is running. Check failures and missing metadata are reported as unknown, not safe.
- rpm-ostree warns that `upgrade --check` can be unreliable. Advisory metadata can
  be incomplete, especially for third-party packages. Flatpaks are not checked.
- This is not a comprehensive vulnerability scanner, and a listed package does not
  necessarily mean every vulnerability is exploitable on your particular machine.
- Notifications depend on the KDE desktop session. No checks run
  while the user is logged out. Fedora release upgrades remain a separate action.

## Install on Fedora Kinoite

Download the RPM matching your Fedora release. From the directory
containing the RPM, replace `VERSION` with its actual version:

```sh
rpm-ostree install ./fedora-atomic-security-notifier-VERSION-1.fc45.noarch.rpm
systemctl reboot
```

The package is system-wide and starts automatically for KDE users after login.
Installation may request authorization and download missing dependencies from
enabled Fedora repositories. Replace the filename with your downloaded RPM.
Select the RPM matching your Fedora version.

The release includes `SHA256SUMS` for checking download integrity. These checksums
are **not signatures**; verify the download source before trusting the RPM. RPMs
in GitHub releases are not currently signed.

Layered packages persist across OS updates; you can remove the downloaded file.
GitHub releases are not an RPM repository: new app versions must be installed
manually, and a major Fedora upgrade may require a compatible new RPM. To uninstall,
run `rpm-ostree uninstall fedora-atomic-security-notifier` and reboot. Notification
history in `~/.local/state/fedora-atomic-security-notifier/` is retained. KDE's
Autostart settings can disable the app for an individual user.

## Development

Install the Python development dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e '.[dev]'
python3 -m pytest
ruff check .
ruff format --check .
python3 -m build
```

The KDE autostart entry starts a systemd user timer, which runs the checker.
The timer stops with the graphical session.

CI tests and builds RPMs for Fedora 44 and 45. A version tag builds and publishes
the RPMs and checksums, with notes generated from conventional commit messages.
