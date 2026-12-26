# Pull requests

Keep each PR focused on one change. Use [Conventional Commits](CONTRIBUTING.md)
for commit subjects and PR titles, for example `fix(ssh): reject expired keys`.
The `conventional-title` check validates the PR title. If it fails, edit the
title without rewriting branch history.

Follow the [testing and compatibility guidance](docs/development.md) and
summarize the checks you ran in the PR description.

Ready PRs by `jhnlsn` from this repository into `main` merge automatically
when checks pass. Use a draft if the user wants to inspect the change
before it lands. Leave [release approval](docs/development.md#releasing)
to the user.
