# tsid

Use ordinary OpenSSH between your Tailscale devices. Each client creates a
dedicated Ed25519 identity, publishes the public key and learns SSH host keys.
Your existing SSH keys and static `authorized_keys` entries stay untouched.

## Personal machines

Use this mode for single-user devices you own under the same Tailscale
account. Local usernames can differ. For example, `john` on a Mac can log in
as `jhnlsn` on Ubuntu. The receiving machine chooses its local login.

1. Connect both devices to Tailscale. Allow the client to reach TCP 7843
   and the OpenSSH port (usually 22). The server must run OpenSSH. Personal
   mode needs no Tailscale app grant. Tagged and shared devices are excluded.
2. On the server, sign in as the non-root account you want to use. Keep
   your existing session open while you test.

```sh
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sudo sh -s -- --server --local-user "$(id -un)"
```

3. On the laptop, run the installer as yourself.

```sh
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sh -s -- --client
tsid status
```

4. After a successful exchange, connect with the server's username and
   Tailscale name. Replace both values in this example.

```sh
ssh jhnlsn@web
```

For a preview, download [install.sh](https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh)
and run `sh install.sh --dry-run --client`. With a package or extracted binary,
use `sudo tsid install --server --local-user "$(id -un)"` or `tsid install --client`.
Linux, macOS and FreeBSD builds are available. Windows is unsupported.

**Trust boundary.** Everyone able to run software on one of your personal
devices may be able to publish their own key for the selected login.
Use this mode only when you trust all users of those devices. See the
[security model](docs/security.md).

## Rotate the client key

Run `tsid rotate` as the client user, then check `tsid status`. The running
agent detects the new public key on its next sync (normally within 10 seconds).
Keep a session open until you verify a fresh login. An unreachable server
may still accept the previous key until its grant expires (24 hours by
default). For a compromised device, revoke it in Tailscale immediately.

The dedicated private key lives at `~/.ssh/tsid/id_ed25519` with mode 0600.
Reinstalling preserves it. The installer adds a managed block to
`~/.ssh/config` so OpenSSH uses this identity for exchanged hosts. The
client leaves your standard key pairs alone.

## Tagged servers and policy grants

For a tagged server, omit `--local-user` and explicitly select the server
tag on your client with `--client --targets tag:server`. To reach both
personal and tagged servers, use `--targets autogroup:self,tag:server`.
Policy mode requires a matching client and server username and an app
grant. Here is an example for a member of `group:ops` running as `john`.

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

See [configuration](docs/configuration.md#capability) and the
[rollout guide](docs/rollout.md) before granting access.

## Commands

| Command | What it does |
|---|---|
| `tsid status` | Role, heartbeat, [discovered agents](docs/operations.md#agent-discovery), versions and exchange receipts |
| `tsid list` | Grants held on a server, host keys held on a client |
| `tsid why <fingerprint or user>` | Which node has access, through which grant, until when |
| `tsid doctor` | Check the installation |
| `tsid rotate` | Replace the dedicated client key pair |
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
