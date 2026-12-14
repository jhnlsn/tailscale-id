# Development and testing

```sh
go test ./...          # unit tests, install.sh behaviour, real unprivileged sshd
scripts/e2e.sh         # headscale + two userspace tailscaled + sshd, ~2 minutes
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

## Layout

| Path | Contents |
|---|---|
| `cmd/tsid` | CLI |
| `internal/tailnet` | LocalAPI wrapper (and a fake for tests) |
| `internal/policy` | Capability parsing and merging |
| `internal/exchange` | Wire format, server, client |
| `internal/store` | State files and audit log |
| `internal/sshd`, `internal/sshclient` | OpenSSH integration |
| `internal/install`, `internal/service`, `internal/sys` | Setup and service managers |

## Releasing

Push a `v*` tag. `release.yml` runs CI, e2e and the installer matrix, then
goreleaser publishes the archives, packages, `install.sh`, signed checksums and
attestations. The Homebrew cask is published only if the repository secret
`HOMEBREW_TAP_TOKEN` exists.

Recommended repository settings:

- Protect `main` and require the `ci` checks.
- Protect `v*` tags.
- Turn on immutable releases.
- Turn on private vulnerability reporting.

## Behaviour learned from testing

- The IPN bus reports peer and policy changes, but a change that only alters a
  capability's value may raise no event. Servers therefore also re-run `WhoIs`
  every `recheck_interval`.
- Userspace `tailscaled` forwards inbound connections to loopback. `WhoIs`
  still identifies the source, but sshd sees `127.0.0.1`.
- On SELinux systems sshd cannot read `var_lib_t`, so the state directory is
  relabelled.
- Some container and image-build environments have `systemctl` without a
  running systemd; install enables the unit and does not fail.

Not yet tested: macOS as an installed server, the Mac App Store variant of
Tailscale, Tailscale's hosted control plane, and FreeBSD on real hardware.
