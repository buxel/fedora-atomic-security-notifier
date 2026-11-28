import importlib.util
import subprocess
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "release_notes", Path(__file__).parents[1] / ".github/scripts/release_notes.py"
)
release_notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_notes)


def test_release_notes_include_features_fixes_and_breaking_changes():
    notes = release_notes.render(
        [
            ("a" * 40, "feat(rpm): add Fedora package", ""),
            ("b" * 40, "fix: report errors", ""),
            ("c" * 40, "refactor!: remove old installer", "BREAKING CHANGE: Use RPM instead."),
            ("d" * 40, "Document behavior", ""),
        ],
        "https://github.com/example/project",
    )
    assert "## Features\n\n- add Fedora package" in notes
    assert "## Fixes\n\n- report errors" in notes
    assert "## Breaking changes\n\n- Use RPM instead." in notes
    assert "## Other changes\n\n- Document behavior" in notes
    assert "https://github.com/example/project/commit/" + "a" * 40 in notes


def test_release_notes_without_commits():
    assert release_notes.render([], "https://example.com") == (
        "No changes since the previous release.\n"
    )


def test_release_notes_use_only_commits_since_previous_tag(tmp_path):
    def git(*args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            check=True,
        )

    git("init", "-q")
    git("commit", "--allow-empty", "-m", "feat: old feature")
    git("tag", "v0.1.0")
    git("commit", "--allow-empty", "-m", "fix: fix a regression")
    git("tag", "v0.2.0")
    result = subprocess.run(
        [sys.executable, spec.origin, "v0.2.0", "https://example.com/repo"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    )
    assert "fix a regression" in result.stdout
    assert "old feature" not in result.stdout
