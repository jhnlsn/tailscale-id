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
  it. It is not rotated; add it to logrotate on busy servers.
- Set `metrics.port` for Prometheus: grants, authorized keys, exchanges,
  rejections and heartbeat age.

## Upgrading

Run `tsid upgrade` for releases that support user installation, or repeat
`./tsid install` from a newer build as the same login. Stop a manually run
agent first. Keep an existing session open until a fresh login succeeds.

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
