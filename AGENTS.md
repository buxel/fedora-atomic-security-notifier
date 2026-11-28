# Project instructions

- Use Conventional Commit subjects, such as `feat: add security alerts` and
  `fix: report unavailable metadata`. Make descriptions meaningful to users.
- Include a `BREAKING CHANGE:` footer for incompatible changes. Release notes are
  generated from commit subjects and breaking-change footers since the previous tag.
- Keep the version in `pyproject.toml` and the RPM spec synchronized. A release tag
  must be `v` followed by that version.
- Do not claim security status is safe when rpm-ostree metadata is unavailable.
