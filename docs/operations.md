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

- `sudo -u tsid /usr/local/bin/tsid authorized-keys <user>` shows what sshd
  gets.
- Connect through the tailnet name or IP. Keys carry `from=` with the client's
  tailnet addresses, so a LAN connection is refused.
- With userspace networking, set `extra_source_addrs`
  ([configuration](configuration.md#userspace-networking)).
- With SELinux, `tsid doctor` checks the state directory's label.
- `sshd -T | grep -i authorizedkeyscommand` should name tsid. sshd keeps the
  first value it reads, so a drop-in that sorts before `10-tsid.conf` wins.

**Host key prompt still appears**
`ssh -G <host> | grep -i knownhostscommand` should name tsid. Then
`tsid known-hosts <host>` should print the host keys.

## Logs, audit, metrics

- Logs: `journalctl -u tsid`, `/var/log/tsid.log` (OpenRC, macOS).
- `audit.jsonl` in the state directory records every grant added, refreshed,
  changed, dropped or rejected, with the reason and the `WhoIs` answer behind
  it. It is not rotated; add it to logrotate on busy servers.
- Set `metrics.port` for Prometheus: grants, authorized keys, exchanges,
  rejections and heartbeat age.

## Upgrading

Run `sudo tsid upgrade` or repeat the installer from the same login.
Keep an existing session open until a fresh login succeeds.

**Migrating from v0.1.0.** Use the new installer directly on each machine.
The old upgrade command passes retired flags. The new installer removes
the old per-user service, reuses the dedicated key, and installs a single
system service running as that login. The system configuration takes
precedence over the old per-user file. Reapply custom targets with
`--targets` and review any other custom settings. Existing policy-based
installations keep requiring grants and are now limited to the chosen
login. The previous system state is archived with a `-v0.1` suffix. Peers rebuild grants on exchange. For a tagged machine,
install with `--policy`. If a different login was configured, uninstall
with `sudo tsid uninstall --purge` before changing it.

Protocol v2 uses a publishing account for policy mode and an empty account for personal mode. Version 1 agents cannot exchange
keys with version 2. Keep a working static key or console available, upgrade
servers first and restart upgraded clients to republish. Servers discard
old grants without an account. Check `tsid status` and confirm a new login
before closing your existing session. Server JSON now indexes grants and
pending keys by `node_id:account`.
