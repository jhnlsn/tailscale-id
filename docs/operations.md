# Operations and troubleshooting

Start with `tsid doctor`, then `tsid status` and `tsid why` on either peer.

## Agent discovery

Every agent checks visible online peers on the configured exchange port
(default TCP 7843) with a read-only `GET /v1/info`. Each agent answers eligible requests.
The requesting peer checks the returned stable node ID against its network map and
local Tailscale identity lookup. Only peers matching `targets` receive login
keys. Personal targets must also answer discovery in personal mode. Older servers can still exchange keys without supporting discovery.

`tsid status` shows previously verified peers. `online` means the last
probe succeeded, `offline` reflects the network map, and `unreachable` means
a later probe failed. Check the last-seen time and host heartbeat for
freshness. Last exchange records the last successful protocol exchange,
even when the server rejected all keys. See receipts for access decisions.
JSON output includes `hosts.agents` keyed by stable node ID when populated.

Discovery runs on network changes and periodic syncs, checking up to eight
peers per pass. Successful probes refresh after 15 minutes. Failed probes
retry after 30 seconds with exponential backoff up to five minutes. Removed
and expired peers disappear on the next discovery pass.

## Managing presented keys

On a peer with tsid installed, choose the Tailscale device that will
initiate SSH. Use its short name, full DNS name, tailnet IP or stable ID.
The agent saves the stable ID, so the device can change addresses or names.
If a replacement device takes over a name, import its keys separately.

```sh
# Choose one input. Files and standard input can contain multiple public keys.
tsid present add --from ipad ~/Downloads/termius.pub
tsid present add --from ipad --key 'ssh-ed25519 AAAA... ipad'
ssh-add -L | tsid present add --from ipad -
tsid present add --from ipad --github USER --dry-run
tsid present add --from ipad --github USER --fingerprint 'SHA256:...'
```

`--dry-run` previews the selection without changing state. Compare the
fingerprint with the SSH client. Omitting `--fingerprint` imports all keys
in the input, including all keys returned by the
[GitHub public SSH keys API](https://docs.github.com/en/rest/users/keys#list-public-keys-for-a-user).
The SSH client needs the matching private key. Only public keys go into
`presented.json` in the importing peer's state directory. Duplicate imports
for one device are harmless. The limit is 16 key and device pairs.
Changes on GitHub or in the original file have no effect after import.

The agent rereads imports during its normal checks. The defaults are five
seconds for local grants and ten seconds for outgoing sync. The importing
peer skips outgoing key exchanges to the selected source. Discovery may
still probe it. The iPad can sleep between connections. It needs Tailscale
active for SSH and direct access to the destination's SSH port.

- Run `tsid present list` on the importer to see the saved fingerprints and
  device IDs. `tsid status` shows the number of imports in local grants and
  exchange errors. If a receiver does not advertise support, check its
  version, `require_proof` setting and userspace networking mode. Only
  ordinary login keys are sent to such a receiver.
- Run `tsid list` or `tsid why 'SHA256:...'` on each destination to check
  the effective grant. A row such as `ipad (via laptop)` identifies both
  the SSH source and the presenter. Verify the host key in Termius
  independently, for example by comparing it with the output of
  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the destination
  when using its Ed25519 host key.
- Run `tsid present remove --from ipad 'SHA256:...'` with the saved device
  name or ID to withdraw one binding. Omit `--from` to withdraw the fingerprint
  from all devices on that importer. Repeat on any other importing peers.
  Keep the agent running to deliver the change. An unreachable peer can
  retain its last grant until expiry (24 hours by default). For a lost
  device, revoke the device in Tailscale immediately.

The [security model](security.md#presented-keys) explains the additional
checks for policy mode, source addresses and signatures.

## Behaviour under failure

| Situation | What happens |
|---|---|
| Agent stopped on a server | Keys keep working until the heartbeat is 10 minutes old, then none are authorized. Static keys still work. |
| `tailscaled` stopped on a server | Personal grants are dropped on recheck. Policy grants are kept until their TTL. |
| Control plane unreachable | Grants hold until their TTL (24h). |
| Grant removed or reduced in the policy | Applied within seconds. |
| Node removed or key expired | Its grants are dropped within seconds. |
| Server rebuilt with new host keys | Its next exchange carries them; clients replace the old ones. |

## Common problems

**`Permission denied (publickey)`**
On the client, `tsid status` shows each server's receipt: which users were
accepted and why anything was rejected.

- *no tsid capability for this source*: no grant in the policy matches, or the
  capability name differs from the server's `capability` setting.
- *publishing account not granted* means the client process username is
  missing from the grant. Check the client service owner and policy.
- No receipt at all: the server is not a `targets` peer, or `tcp:7843` is not
  allowed.

**The server has a grant but sshd refuses the key**

- Inspect `~/.ssh/authorized_keys` on the destination. Entries between
  `# BEGIN tsid` and `# END tsid` should contain a future `expiry-time`.
  `tsid authorized-keys "$(id -un)"` previews eligible grants, including in
  shadow mode. The preview omits the file's heartbeat expiry.
- Confirm SSH public key login is enabled and the server reads this file.
  tsid refuses symlinks, hard-linked files, mismatched ownership, writable
  group/other permissions, and incomplete or duplicate markers.
- Connect through the tailnet name or IP. Keys carry `from=` with the client's
  tailnet addresses, so a LAN connection is refused.
- With userspace networking, set `extra_source_addrs`
  ([configuration](configuration.md#userspace-networking)).
**Host key prompt still appears**
`ssh -G <host> | grep -i knownhostscommand` should name tsid. Then
`tsid known-hosts <host>` should print the host keys.

## Logs, audit, metrics

- Use `journalctl --user -u tsid` on systemd or `agent.log` in the macOS
  state directory. Foreground agents log to standard error.
- `audit.jsonl` in the state directory records every grant added, refreshed,
  changed, dropped or rejected, with the reason and the `WhoIs` answer behind
  it.
- At 10 MiB, `audit.jsonl` and the macOS `agent.log` move to a `.1` file that
  replaces the previous one, so each takes about 20 MiB at most.
- Set `metrics.port` for Prometheus: grants, authorized keys, exchanges,
  rejections and heartbeat age.

## Upgrading

Run upgrades as the login that owns the agent. No sudo is needed. Keep an
SSH session open and upgrade one machine first. Stop a manually run agent
before installing and start it again afterwards.

**From v0.3.0**, choose a published 0.x user release from
[GitHub Releases](https://github.com/jhnlsn/tailscale-id/releases) and
replace `vX.Y.Z` below with its exact tag. Plain `upgrade` in v0.3.0
follows GitHub's latest release, which could eventually be another major.

```sh
~/.local/bin/tsid upgrade --version vX.Y.Z
~/.local/bin/tsid doctor
~/.local/bin/tsid status
```

Test fresh SSH connections in both directions with a machine still on the
old release. Then roll out that same tag to the rest, one machine at a time.
For automation, use the same commands as each login with Ansible
`serial: 1` and `become: false`. The bundled installation playbook
selects `--policy`, so avoid it for personal machines. Peer versions in
`status` reflect the last discovery and may take 15 minutes to refresh.

**In this checkout**, `tsid upgrade --check` reports the selected release
without running the installer. `tsid upgrade` selects the highest stable
version within the installed major and skips an equal or older version.
It verifies the release's signature first, so the machine must be able to reach
`tuf-repo-cdn.sigstore.dev` as well as GitHub. `TSID_BASE_URL` can name an HTTPS
mirror of a signed release.
A major change or rollback requires an explicit `--version`. Read the
migration notes first. There is no automatic update schedule.
See the [compatibility policy](development.md#compatibility).

### Package managers

The Linux packages supply `/usr/local/bin/tsid`. Once you run
`tsid install`, the service and SSH configuration use a separate copy at
`~/.local/bin/tsid`. Updating the package alone leaves that copy unchanged.
After updating a package, run `/usr/local/bin/tsid install` as the agent
owner to refresh it (repeat `--shadow` if applicable), or manage the user
copy directly with `~/.local/bin/tsid upgrade`.
The optional Homebrew cask follows the same copy-on-install model.

### Migrating system installations

A system-wide installation must be retired by its administrator first.
The installer checks for older units and the tsid sshd drop-in and refuses
to start a competing user service. Review any old custom settings and
select `--policy` again if the system installation required grants. A user
install leaves system configuration and state untouched.

## Uninstalling

Run `tsid uninstall` to remove the user service, default state and both
managed SSH sections. It preserves the dedicated identity and config.
`--purge` also removes the config. A custom state directory stays in place.
To remove the executable as well, use `sh install.sh --uninstall` from the
matching user release. A manual agent must be stopped before uninstall.
