# Development and testing

```sh
go test ./...          # unit tests, install.sh behaviour, real unprivileged sshd
scripts/e2e.sh         # headscale + two userspace tailscaled + sshd, several minutes
```

Neither needs root or Docker, and neither touches your own tailnet. The e2e
suite uses [Headscale](https://github.com/juanfont/headscale) as the control
server because it implements app capability grants.

The full installer test changes the machine it runs on. Use a throwaway VM or
container only:

```sh
goreleaser release --snapshot --clean --skip=sign,publish
test/installer/artifacts.sh art
docker run --rm -v "$PWD/art:/art:ro" debian:12 sh /art/container.sh
# or, on a booted throwaway machine:
sudo TSID_DISPOSABLE=1 sh art/system.sh art
```

## Coverage

The [feature inventory](test-coverage.md) maps each behavior to success and
failure cases. CI runs the race detector and reports statement coverage for
each package and the project. To inspect uncovered statements locally, run

```sh
go test -race -count=1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
go tool cover -html=coverage.out
```

CI also fuzzes capability merging, key parsing, request and response decoding,
and managed SSH file edits. To reproduce one target locally, run

```sh
go test -run='^$' -fuzz='^FuzzManagedBlock$' -fuzztime=30s ./internal/sshd
```

## Layout

| Path | Contents |
|---|---|
| `cmd/tsid` | CLI |
| `internal/tailnet` | LocalAPI wrapper (and a fake for tests) |
| `internal/policy` | Capability parsing and merging |
| `internal/exchange` | Wire format, server, client |
| `internal/store` | State files and audit log |
| `internal/release` | Release signature checks |
| `internal/sshd`, `internal/sshclient` | OpenSSH integration |
| `internal/install`, `internal/service`, `internal/sys` | Setup and service managers |

## Compatibility

Use `vMAJOR.MINOR.PATCH`. Starting with v0.3.0, **every stable release in
the same major must interoperate in both directions**. A patch fixes bugs.
A minor adds compatible features. Only a major can break existing behaviour.
This guarantee also applies to 0.x, which is stricter than
[Semantic Versioning](https://semver.org/).

- Keep discovery, key exchange, receipts, host key checks, rotation and
  revocation working when either peer upgrades first. Keep `/v1/info` and
  `/v1/exchange` speaking protocol 2 throughout 0.x. Add optional fields
  with safe defaults. Require positive peer support before depending on a
  new feature. Reject incompatible proofs and protocols. Never relax
  ownership, account, grant or expiry checks to accept an older peer.
- Preserve existing CLI and JSON interfaces, SSH integration, identities
  and configuration across upgrades and rollbacks. v0.3.0 rejects unknown
  TOML settings, so keep new settings out of the shared default file.
  Keep `state.json` at schema 2 and `hosts.json` at schema 1 in 0.x. Older
  writers can discard extra fields. Store new data separately if losing
  it would change access decisions.
- Keep signing `checksums.txt` from `.github/workflows/release.yml`, with
  `install.sh` and every archive listed in it. `tsid upgrade` refuses a release
  signed by any other workflow, so renaming that file strands installed agents.
- Before a major release, document the migration and rollback path and
  update `version.Major` and the compatibility baseline. A breaking
  installer must refuse unpinned upgrades from v0.3.0, which follows
  GitHub's latest release and looks for `# tsid-user-install-v1`.

Fetch the release tags with `git fetch --tags` before running
`sh scripts/e2e.sh -run '^TestMixedVersions$' -v`. The suite builds a peer
from each previous stable tag in the current major and tests discovery,
exchange, real SSH both ways and key rotation against the working tree.
For user releases it also checks that each CLI can read the other's
default config and state. Legacy system releases get peer tests only.

## Releasing

Push a `vMAJOR.MINOR.PATCH` tag. `release.yml` requires CI, the mixed-version
and other end-to-end tests, and the installer matrix to pass before
goreleaser publishes the archives, packages, `install.sh`, signed checksums and
attestations. The Homebrew cask is published only if the repository secret
`HOMEBREW_TAP_TOKEN` exists.

Recommended repository settings:

- Protect `main` and require pull requests. Keep the existing CI checks and
  require `conventional-title` from GitHub Actions. Enable this requirement
  after the workflow lands on `main` and has passed at least once. Edit the
  [titles of open PRs](../CONTRIBUTING.md#pull-request-titles) to trigger
  the check before making it mandatory.
- Allow only squash merges. Under **Settings → General → Pull Requests**,
  choose **Pull request title and description** for squash commits. Keep
  the validated title when merging.
- Protect `v*` tags.
- Turn on immutable releases.
- Turn on private vulnerability reporting.

## Behaviour learned from testing

- The IPN bus reports peer and policy changes, but a change that only alters a
  capability's value may raise no event. Servers therefore also re-run `WhoIs`
  every `recheck_interval`.
- Userspace `tailscaled` forwards inbound connections to loopback. `WhoIs`
  still identifies the source, but sshd sees `127.0.0.1`.
- When there is no active user service manager, the installer prints the
  foreground command. The disposable Linux test harness sets up accounts
  and sshd as root and runs the installer as a regular login.

Not yet tested: macOS as an installed server, the Mac App Store variant of
Tailscale, Tailscale's hosted control plane, and FreeBSD on real hardware.
