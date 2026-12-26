# tsid

Use ordinary OpenSSH between your Tailscale devices. Install the same agent
on each SSH host. [Client-only devices](#ssh-from-an-ipad-or-phone) can use
an existing SSH key without running tsid.

Each peer creates its own Ed25519 identity, sends its public key to eligible
peers, and learns their SSH host keys. It also checks incoming keys for the
local login. Existing SSH keys and static `authorized_keys` entries stay
untouched.

## Personal machines

Use untagged, single-user devices owned by the same Tailscale account.
Shared devices are excluded. Allow TCP 7843 between peers and the OpenSSH
port (usually 22) in each direction you want to log in. No app grant is needed.

On **each machine**, sign in as the account you want to use. Keep an
existing session open while testing. From this checkout, run

```sh
go build -o tsid ./cmd/tsid
./tsid install
export PATH="$HOME/.local/bin:$PATH"
tsid status
```

The installer runs without sudo. It copies the program to `~/.local/bin/tsid`
and starts a macOS LaunchAgent or systemd user service when available.
If there is no active user service manager, run `tsid agent` in your session.
On a host where user services stop at logout, keep an independent way to
log in. Managed keys expire after the agent stops refreshing them.

- **Incoming connections** use a marked section of `~/.ssh/authorized_keys`
  for the account running the agent. Each entry restricts the source address
  and expires automatically. Entries outside that section stay intact.
- **Outgoing connections** use a marked section of `~/.ssh/config` to select
  the dedicated identity and check the peer's host keys.

Incoming SSH requires an existing OpenSSH server that reads this account's
`authorized_keys` and supports `expiry-time`. tsid leaves the system SSH
configuration alone and never enables remote login.

Usernames can differ. After the exchange succeeds, connect using the
destination's account and Tailscale name. For example, from John’s Mac
to his Linux machine and back:

```sh
# From the Mac
ssh jhnlsn@web
# From the Linux machine
ssh john@mac
```

Use `./tsid install --dry-run` to preview setup. For prebuilt binaries, see
[GitHub Releases](https://github.com/jhnlsn/tailscale-id/releases).
User installation starts with v0.3.0.

**Rolling upgrades.** Starting with v0.3.0, minor and patch releases in
the same major must work together in both directions, including during
0.x. Breaking changes require a new major. See the
[compatibility policy](docs/development.md#compatibility) and
[upgrade guide](docs/operations.md#upgrading).

**Trust boundary.** Everyone able to run software on one of your personal
devices may be able to publish their own key for the selected login.
Use this mode only when you trust all users of those devices. See the
[security model](docs/security.md).

## SSH from an iPad or phone

Run Tailscale and Termius on the iPad. Keep the private key in Termius.
On one of your personal tsid machines, import the matching **public** key
and name the iPad as the source. Replace `ipad` with its Tailscale name.

```sh
tsid present add --from ipad ~/Downloads/termius.pub
tsid present list
tsid status
```

If the key is on GitHub, preview the fingerprints and choose the one that
matches Termius. Replace the username and fingerprint below.

```sh
tsid present add --from ipad --github USER --dry-run
tsid present add --from ipad --github USER --fingerprint 'SHA256:...'
```

The agent applies the key locally and sends it to its configured targets.
Each receiving machine needs a build with `present` support. The iPad only
needs network access to the SSH port. In Termius, use the destination's
Tailscale name, its local login, and the matching key. Verify the host
fingerprint on first connection. The iPad needs neither sshd nor tsid.

This grants incoming access from that specific Tailscale device. The
presenter and iPad must be untagged, unshared devices with the same owner.
GitHub imports are snapshots. To revoke a key, run
`tsid present remove 'SHA256:...'` on the machine that imported it.
See [managing presented keys](docs/operations.md#managing-presented-keys)
for other inputs, policy requirements and expiry.

## Rotate the key

Run `tsid rotate` as the login user, then check `tsid status`. The running
agent detects the new public key on its next sync (normally within 10 seconds).
Keep a session open until you verify a fresh login. An unreachable server
may still accept the previous key until its grant expires (24 hours by
default). For a compromised device, revoke it in Tailscale immediately.

The dedicated private key lives at `~/.ssh/tsid/id_ed25519` with mode 0600.
Reinstalling preserves it. The installer adds a managed block to
`~/.ssh/config` so OpenSSH uses this identity for exchanged hosts. The
agent leaves your standard key pairs alone.

## Tagged servers and policy grants

For a tagged peer, install with `--policy` to require an app grant for
incoming keys. On machines connecting to it, select its tag with
`--targets tag:server`. To reach both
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
| `tsid status` | Local login, heartbeat, [discovered agents](docs/operations.md#agent-discovery), versions and exchange receipts |
| `tsid list` | Incoming grants and trusted host keys |
| `tsid why <fingerprint or user>` | Which node has access, through which grant, until when |
| `tsid doctor` | Check the installation |
| `tsid present add/list/remove` | Manage SSH public keys for client-only Tailscale devices |
| `tsid rotate` | Replace the dedicated client key pair |
| `tsid upgrade --check` | Show the selected release without installing it |
| `tsid upgrade` | Install the newest stable release in the current major if newer |
| `tsid upgrade --version vX.Y.Z` | Install a specific user release, including a deliberate rollback or major upgrade |
| `tsid uninstall` | Remove the user service, managed SSH sections and default state. Add `--purge` to remove the config. |

The table describes this checkout. **On v0.3.0**, plain `tsid upgrade`
follows GitHub's latest release, `--check` is unavailable, and the download
isn't verified. Use `--version` to pin the first upgrade, and see below to
verify it first.

## Verifying a download

`tsid upgrade` does this for you. Before running anything, it checks that
this repository's release workflow signed the files for that exact version,
using Sigstore's public keys. It refuses the upgrade if a signature is missing
or wrong. You don't need extra tools.

For a first install, download the files and check them yourself before running
any code. This checks the v0.3.0 installer and Apple Silicon archive with the
[GitHub CLI](https://cli.github.com/manual/gh_attestation_verify).

```sh
verify_release() {
  gh attestation verify "$1" --repo jhnlsn/tailscale-id \
    --signer-workflow jhnlsn/tailscale-id/.github/workflows/release.yml \
    --source-ref refs/tags/v0.3.0
}
verify_release install.sh && verify_release tsid_0.3.0_darwin_arm64.tar.gz
```

You can also verify the signed checksum manifest and compare its hashes
with your local files.

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity 'https://github.com/jhnlsn/tailscale-id/.github/workflows/release.yml@refs/tags/v0.3.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The installer always checks the archive's checksum. If `cosign` is installed
it also requires a valid signature. Without `cosign` it says that the
signature was not checked.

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
