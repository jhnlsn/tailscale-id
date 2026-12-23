# Configuration

## Where it lives

Each login has its own `~/.config/tsid/config.toml`. If set,
`XDG_CONFIG_HOME` replaces `~/.config`. The default state directory is
`~/.local/state/tsid` on Linux and FreeBSD (`XDG_STATE_HOME` is respected)
and `~/Library/Application Support/tsid/state` on macOS.

The installer derives the login and home from the operating system. The
agent rejects a different `local_user`. Unknown settings are errors. The
legacy `role` setting is for reading old configurations only. Omit it for
a two-way peer. Reinstalling preserves explicit policy mode.

After editing, restart the agent with `systemctl --user restart tsid` on
Linux or `launchctl kickstart -k gui/$(id -u)/dev.tsid.agent` on macOS.
Restart `tsid agent` yourself if you run it in the foreground.

For OpenSSH settings see [ssh_config](https://man.openbsd.org/ssh_config)
for outgoing connections and [sshd_config](https://man.openbsd.org/sshd_config)
for the system SSH server. The per-user [authorized_keys format](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT)
controls which keys can authenticate to the account.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `local_user` | invoking login | Non-root account that runs the agent and receives incoming grants. |
| `policy_only` | false | Require explicit app grants for incoming keys. Otherwise require a signed key from an untagged device with the same Tailscale owner. |
| `capability` | `github.com/jhnlsn/tailscale-id/cap/ssh` | Capability name read from the tailnet policy. |
| `port` | `7843` | Exchange port. The grant must allow `tcp:<port>`. |
| `targets` | `["autogroup:self"]` | Personal devices and/or explicit server tags. |
| `login_keys` | `~/.ssh/tsid/id_ed25519.pub` | Reinstalling selects the dedicated identity. |
| `host_keys` | `["/etc/ssh/ssh_host_*_key.pub"]` | Host public keys a server publishes. |
| `grant_ttl` | `24h` | A grant not refreshed in this time is dropped. |
| `refresh_interval` | `30m` | How often a client re-sends its keys. |
| `recheck_interval` | `5s` | How often a server re-checks its grants against `tailscaled`. |
| `heartbeat_max_age` | `10m` | Limit how long managed entries remain valid after the last heartbeat or successful check of the device. |
| `shadow` | `false` | Collect grants and remove any managed incoming keys. |
| `require_proof` | `false` | Require proof of each login key in policy mode and disable incoming presented keys in either mode. |
| `prove_keys` | true | Sign each key, using `ssh-agent` or an unencrypted private key beside the `.pub` file. |
| `listen` | every tailnet IP | Restricts binding to this node’s active Tailscale IPs. An optional port must match `port`. Wildcards, hostnames, LAN addresses and other nodes’ IPs disable the listener. Userspace networking permits only `127.0.0.1` for local forwarding. |
| `socks5` | | SOCKS5 proxy used to reach peers (userspace `tailscaled`). |
| `extra_source_addrs` | | Extra addresses for direct login keys only. [Presented keys](operations.md#managing-presented-keys) always use the selected device’s tailnet addresses. |
| `socket` | platform default | `tailscaled` LocalAPI socket. |
| `state_dir` | see above | State directory. |
| `metrics.port` | `0` (off) | Prometheus endpoint for verified, unexpired Tailscale peers. |
| `hooks.command` | | Shell command run when a grant changes. |
| `hooks.webhook` | | URL that receives the same event as JSON. |

## Dedicated identity

The agent creates and reuses a dedicated Ed25519 pair in `~/.ssh/tsid`.
The agent needs the unencrypted private key for unattended proof of possession.
Personal mode always requires proof. The installer selects the dedicated
identity on each install and leaves other key pairs untouched. Uninstall
retains the identity, including with `--purge`.

## Capability

These rules apply when `policy_only` is enabled.

```json
"app": {
  "github.com/jhnlsn/tailscale-id/cap/ssh": [
    { "users": ["deploy"], "options": ["no-pty", "no-agent-forwarding"] }
  ]
}
```

- `users` (required): local account names. Only the exact, case-sensitive
  username of the publishing process can receive its keys. No wildcards.
  The destination must also have that exact login configured.
- `options` (optional): any of `no-pty`, `no-agent-forwarding`,
  `no-port-forwarding`, `no-X11-forwarding`, `command="..."`.

An entry with any other option is ignored completely, so a typo can never
widen access.

When several grants apply to one source, their users are combined. For each
user:

- An entry without options wins, and the user is unrestricted. More generally,
  an entry is ignored if another entry has only some of its options.
- Otherwise the options of all remaining entries apply together. Two entries
  with `no-pty` and `no-port-forwarding` give a key with both.
- Entries that force different commands give no access for that user, and the
  receipt reports the conflict.

v0.3.0 and earlier kept only the options shared by all entries, so two
different forced commands produced an unrestricted key.

## Userspace networking

With `tailscaled --tun=userspace-networking` there is no network interface.
Inbound tailnet connections arrive on loopback and outbound ones need the
SOCKS5 proxy:

```toml
socks5 = "127.0.0.1:1055"                    # tailscaled --socks5-server
extra_source_addrs = ["127.0.0.1", "::1"]
```

`extra_source_addrs` lets a granted key be used from loopback, so anyone who
can already run code on the server and holds that private key can use it
there. `tsid doctor` warns when userspace networking is detected and this is
unset.

## Hooks

The command gets `TSID_EVENT`, `TSID_NODE`, `TSID_NODE_NAME`, `TSID_USERS`,
`TSID_KEYS` and `TSID_REASON` in its environment and the event as JSON on
stdin. It runs as the agent's user. Events are delivered in order in the
background; a slow hook never delays an access decision.
