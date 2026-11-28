#!/usr/bin/env python3
"""Generate release notes from commits between the previous version tag and a tag."""

import re
import subprocess
import sys

CONVENTIONAL = re.compile(r"^(?P<type>[a-z]+)(?:\([^)]+\))?(?P<breaking>!)?: (?P<text>.+)$")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def previous_tag(tag):
    parents = git("rev-list", "--parents", "-n", "1", tag).split()
    if len(parents) == 1:
        return None
    result = subprocess.run(
        ["git", "describe", "--tags", "--match", "v[0-9]*", "--abbrev=0", parents[1]],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        if "No names found" in result.stderr or "No tags can describe" in result.stderr:
            return None
        raise RuntimeError(f"Could not find previous release tag: {result.stderr.strip()}")
    return result.stdout.strip()


def render(commits, repository):
    sections = {"Breaking changes": [], "Features": [], "Fixes": [], "Other changes": []}
    for sha, subject, body in commits:
        match = CONVENTIONAL.match(subject)
        breaking = re.search(r"^BREAKING[ -]CHANGE: (.+)$", body, re.MULTILINE)
        if breaking or (match and match.group("breaking")):
            section = "Breaking changes"
            description = breaking.group(1) if breaking else match.group("text")
        elif match:
            section = {"feat": "Features", "fix": "Fixes"}.get(match.group("type"), "Other changes")
            description = match.group("text")
        else:
            section = "Other changes"
            description = subject
        sections[section].append(f"- {description} ([{sha[:7]}]({repository}/commit/{sha}))")
    lines = []
    for title, items in sections.items():
        if items:
            lines.extend([f"## {title}", "", *items, ""])
    return "\n".join(lines) if lines else "No changes since the previous release.\n"


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: release_notes.py TAG REPOSITORY_URL")
    tag, repository = sys.argv[1:]
    git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    previous = previous_tag(tag)
    revision = f"{previous}..{tag}" if previous else tag
    fields = git("log", "--reverse", "-z", "--format=%H%x00%s%x00%b", revision).split("\0")
    if fields[-1] == "":
        fields.pop()
    if len(fields) % 3:
        raise RuntimeError("Unexpected git log format")
    commits = list(zip(fields[::3], fields[1::3], fields[2::3], strict=True))
    print(render(commits, repository.rstrip("/")), end="")


if __name__ == "__main__":
    main()
