# Configuration

## Where it lives

| Role | Config | State |
|---|---|---|
| Server (Linux, macOS) | `/etc/tsid/config.toml` | `/var/lib/tsid` |
| Server (FreeBSD) | `/usr/local/etc/tsid/config.toml` | `/var/db/tsid` |
| Client (Linux) | `~/.config/tsid/config.toml` | `~/.local/state/tsid` |
| Client (macOS) | `~/.config/tsid/config.toml` | `~/Library/Application Support/tsid/state` |

`tsid install` writes the file if it is missing and otherwise keeps it.
Unknown settings are an error. Restart the agent after editing:
`systemctl restart tsid`, `rc-service tsid restart`, or
`systemctl --user restart tsid`.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `role` | set by install | `"server"` or `"client"`. A server is also a client. |
| `local_user` | empty | Server only. Set a non-root account to accept signed keys exclusively from untagged devices with the same Tailscale owner. Empty selects app grants. |
| `capability` | `github.com/jhnlsn/tailscale-id/cap/ssh` | Capability name read from the tailnet policy. |
| `port` | `7843` | Exchange port. The grant must allow `tcp:<port>`. |
| `targets` | `["autogroup:self"]` on clients, empty on servers | Personal devices and/or explicit server tags. |
| `login_keys` | client: `~/.ssh/tsid/id_ed25519.pub` | Public key files to publish (globs allowed). A server publishes none unless set. |
| `host_keys` | `["/etc/ssh/ssh_host_*_key.pub"]` | Host public keys a server publishes. |
| `grant_ttl` | `24h` | A grant not refreshed in this time is dropped. |
| `refresh_interval` | `30m` | How often a client re-sends its keys. |
| `recheck_interval` | `5s` | How often a server re-checks its grants against `tailscaled`. |
| `heartbeat_max_age` | `10m` | Server state older than this authorizes nothing. |
| `shadow` | `false` | Collect grants without wiring sshd. |
| `require_proof` | `false` | Server: accept a login key only with a signature proving the client holds the private key. |
| `prove_keys` | true on clients | Client: sign each key, using `ssh-agent` or an unencrypted private key beside the `.pub` file. |
| `listen` | every tailnet IP | Server only. Restricts binding to this node’s active Tailscale IPs. An optional port must match `port`. Wildcards, hostnames, LAN addresses and other nodes’ IPs disable the listener. Userspace networking permits only `127.0.0.1` for local forwarding. |
| `socks5` | | SOCKS5 proxy used to reach peers (userspace `tailscaled`). |
| `extra_source_addrs` | | Extra addresses in each key's `from=` list. |
| `socket` | platform default | `tailscaled` LocalAPI socket. |
| `state_dir` | see above | State directory. |
| `metrics.port` | `0` (off) | Prometheus endpoint for verified, unexpired Tailscale peers. This is the only optional listener in client mode. |
| `hooks.command` | | Shell command run when a grant changes. |
| `hooks.webhook` | | URL that receives the same event as JSON. |

## Dedicated identity

The client creates and reuses a dedicated Ed25519 pair in `~/.ssh/tsid`.
The agent needs the unencrypted private key for unattended proof of possession.
Personal mode always requires proof. Explicit custom `login_keys` remain
supported. They are never rotated by tsid. Reinstalling migrates the old
default pair of public key paths to the dedicated identity without changing
the originals. Uninstall retains the identity, including with `--purge`.

## Capability

These rules apply when `local_user` is empty.

```json
"app": {
  "github.com/jhnlsn/tailscale-id/cap/ssh": [
    { "users": ["deploy"], "options": ["no-pty", "no-agent-forwarding"] }
  ]
}
```

- `users` (required): local account names. Only the exact, case-sensitive
  username of the publishing process can receive its keys. No wildcards.
  A server configured to publish login keys runs as its service account.
- `options` (optional): any of `no-pty`, `no-agent-forwarding`,
  `no-port-forwarding`, `no-X11-forwarding`, `command="..."`.

An entry with any other option is ignored completely, so a typo can never
widen access.

When several grants apply to one source, the most permissive result wins:
users are combined, and for each user the options are dropped if any entry
grants that user without options. Otherwise the options shared by all entries
for that user apply.

## Userspace networking

With `tailscaled --tun=userspace-networking` there is no network interface.
Inbound tailnet connections arrive on loopback and outbound ones need the
SOCKS5 proxy:

```toml
socks5 = "127.0.0.1:1055"                    # tailscaled --socks5-server
extra_source_addrs = ["127.0.0.1", "::1"]    # servers only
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
