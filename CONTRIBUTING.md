# Contributing to tailscale-id

Keep each pull request focused on one logical change. Describe why it is
needed and how you tested it. See [Development and testing](docs/development.md)
for test commands and compatibility requirements.

All PRs into `main` must pass the [merge checks](docs/development.md#merging).
GitHub automatically squash-merges ready PRs from `jhnlsn` on branches in
this repository. A maintainer merges other contributors' PRs.

## Pull request titles

Use a [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
subject for the PR title. It becomes the subject of the squash commit on
`main`. The `conventional-title` check runs when you open, edit or reopen a PR
and when you push commits. To fix a failed check, edit the PR title.
Intermediate commit messages are up to you.

```text
feat(agent): report the next key rotation
fix(ssh): reject expired grants
docs: clarify the upgrade steps
ci(deps): update the checkout action
feat(config)!: remove the legacy configuration format
```

- Choose a lowercase type from `feat`, `fix`, `docs`, `style`, `refactor`,
  `perf`, `test`, `build`, `ci`, `chore` or `revert`.
- Optionally add a scope in parentheses. Use letters, digits, dots, underscores,
  slashes or hyphens.
- Mark breaking changes with `!` immediately before the colon. Explain the
  migration and rollback in the PR description and follow the
  [compatibility policy](docs/development.md#compatibility).
- Follow the colon with one space and a short description of the change.
