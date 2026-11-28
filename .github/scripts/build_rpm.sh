#!/bin/sh
set -eu

root=$(pwd)
topdir="$root/.build/rpmbuild"
project_version=$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
spec_version=$(rpmspec -q --queryformat '%{VERSION}\n' packaging/fedora-atomic-security-notifier.spec)
if [ "$project_version" != "$spec_version" ]; then
    echo "Version mismatch: pyproject.toml=$project_version, RPM spec=$spec_version" >&2
    exit 1
fi
mkdir -p "$topdir/SOURCES"
python3 -m build --sdist --no-isolation --outdir "$topdir/SOURCES"
cp packaging/fedora-atomic-security-notifier.desktop "$topdir/SOURCES/"
rpmbuild -ba --define "_topdir $topdir" packaging/fedora-atomic-security-notifier.spec
