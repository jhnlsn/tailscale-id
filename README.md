# tsid

`tsid` is a small agent that distributes SSH keys between nodes on a
[Tailscale](https://tailscale.com) tailnet, so plain OpenSSH works across it
without Tailscale SSH and without a central key server.

- Laptops and servers publish their SSH **login keys**. A server accepts them
  only for the account matching the publishing process’s username, and only
  when the tailnet policy permits that account.
- Servers publish their SSH **host keys**. Clients trust them automatically,
  so there is no "are you sure you want to continue connecting?" prompt.
- Access is defined in the tailnet policy file. Each server enforces it with
  stock `sshd`.
- Removing a grant or a node revokes access within seconds.

`tsid` trusts your tailnet. Whoever controls the tailnet policy controls SSH
access. See [docs/security.md](docs/security.md).

## Requirements

- Tailscale installed and connected on every node (`tailscale up`).
- Servers: Linux, macOS or FreeBSD with OpenSSH. Windows is not supported.
- Clients: OpenSSH 8.5 or later for `KnownHostsCommand`; older versions get a
  managed known_hosts file.

## Set up

### 1. Allow it in the tailnet policy

```json
"grants": [
  {
    "src": ["group:ops"],
    "dst": ["tag:server"],
    "ip":  ["tcp:22", "tcp:7843"],
    "app": {
      "github.com/jhnlsn/tailscale-id/cap/ssh": [
        { "users": ["john"] }
      ]
    }
  }
]
```

Run the client as your own user. For example, a client running as `john`
publishes keys only for `john` on the server. The account must exist there
and be listed in `users`. Restrict the grant to the accounts you trust that
device to claim. See
[docs/configuration.md](docs/configuration.md#capability).

### 2. Install

```sh
# On each server (needs root)
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sudo sh -s -- --server

# On your laptop (run as yourself)
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sh -s -- --client
```

To read the script before running it:

```sh
curl -fsSLO https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh
less install.sh
sh install.sh --dry-run --client
```

`.deb`, `.rpm` and `.apk` packages are attached to each release. After
installing one, run `sudo tsid install --server` or `tsid install --client`.

### 3. Connect

```sh
ssh john@web
```

On an existing fleet, start with shadow mode: [docs/rollout.md](docs/rollout.md).

## Commands

| Command | What it does |
|---|---|
| `tsid status` | Role, heartbeat, [discovered agents](docs/operations.md#agent-discovery), versions and exchange receipts |
| `tsid list` | Grants held on a server, host keys held on a client |
| `tsid why <fingerprint or user>` | Which node has access, through which grant, until when |
| `tsid doctor` | Check the installation |
| `tsid upgrade` | Upgrade to the latest release |
| `tsid uninstall` | Remove services and configuration; static keys are untouched |

On Fedora, RHEL and derivatives, `sudo` does not search `/usr/local/bin`; use
`sudo /usr/local/bin/tsid`.

## Verifying a download

```sh
gh attestation verify tsid_<ver>_linux_amd64.tar.gz --repo jhnlsn/tailscale-id

cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/jhnlsn/tailscale-id/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`install.sh` runs the cosign check itself when `cosign` is installed.

## Documentation

- [Configuration](docs/configuration.md)
- [Rolling out to an existing fleet](docs/rollout.md)
- [Operations and troubleshooting](docs/operations.md)
- [Security model](docs/security.md)
- [Development and testing](docs/development.md)
- [Cloud-init and Ansible examples](deploy/)

## License

`tsid` is licensed under the [Apache License 2.0](LICENSE). Release archives and
packages include `THIRD_PARTY_NOTICES`, with the licenses of the code compiled
into the binary.

`tsid` is an independent project. It is not affiliated with or endorsed by
Tailscale Inc. Tailscale is a trademark of Tailscale Inc.
