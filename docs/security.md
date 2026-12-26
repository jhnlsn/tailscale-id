# Security model

## What tsid trusts

tsid **trusts the tailnet**. It relies on:

| Assurance | Source |
|---|---|
| A connection from a tailnet IP comes from the node that owns it | WireGuard and the netmap |
| That node's stable ID, owner and tags | LocalAPI `WhoIs` |
| Which nodes are members and which have expired | LocalAPI and the IPN bus |
| SSH login | The configured local account and same owner, or an explicit policy grant |

Whoever controls the tailnet (its admins, or anyone who can edit the policy or
add a node) can grant SSH access. Turn on device approval, key expiry and, if
you want protection from the control plane itself, Tailnet Lock. tsid inherits
whatever they give you.

## Personal mode

By default a peer accepts a signed publication from a device with
the same nonzero Tailscale owner ID. Both peers must be untagged, active
and free of Tailscale sharing indicators. The client omits its username.
The server rejects requests that select an account. It checks ownership
again on network changes and every five seconds, dropping the personal
grant if identity verification fails. Tagged servers require policy mode.

Trust every user on a personal device. The signature proves possession of
a key, not which human controls it. Tailscale authenticates the device owner.
Private keys are unencrypted for unattended operation and protected by
local filesystem permissions.

## Limiting key submissions in policy mode

Restrict TCP 7843 and the SSH app capability to the intended internal group.
Review overlapping grants and ACLs, including wildcard rules. Tailscale
[documents which devices autogroup:member includes](https://tailscale.com/docs/reference/troubleshooting/grants).
Use explicit tags for approved service nodes. A successful WhoIs lookup
identifies the peer and does not independently establish organization membership.

An identified, unexpired peer that can reach the port may submit a key.
Without a usable grant the server can retain it as pending until expiry.
A later policy grant can activate it. Discovery only reports server metadata
and cannot submit or activate keys. For proof that a submitter controls
the private key, enable `prove_keys` on clients before enabling
`require_proof` on servers.

## Client account scope in policy mode

The client resolves its effective UID to a local username and sends that
account with its keys. The server intersects the account with the device’s
grant on every exchange and policy recheck. OpenSSH gets keys only for that
same account. The destination also checks its configured login. A proof of
possession covers the account, both node IDs, the key and the timestamp.

Tailscale authenticates the device. The username is a client assertion.
A modified client can claim any account the policy allows that device,
even with proof of possession of its own key. Grant only the accounts you
trust every user of that device to access. For mutually untrusted users,
use separate device identities and narrow grants.

## Presented keys

A trusted peer can sign a list of additional public keys for a specific
device such as an iPad. The signature binds the device IDs and keys to the
presenter, destination, account scope and time. The signing key must also
pass the normal login proof in the same exchange. The presenter vouches
for the association. OpenSSH verifies possession of the corresponding
private key when the device logs in. Check imported fingerprints carefully.

The receiving agent uses its own netmap and `WhoIs` to verify the source's
stable ID, owner and tailnet addresses. The presenter and source must be
unshared, untagged, unexpired devices with the same nonzero owner ID.
Personal mode also requires the destination to have that owner. The
importer's local login uses the same source checks for its own imports.

Policy destinations require the SSH source to hold its own app grant for
the login. A remote presenter must also hold a grant for that account.
Both sets of restrictions apply. Conflicting forced commands prevent
access. Enabling `require_proof` rejects presented keys entirely.

Each presented key is restricted to the source device's verified tailnet
addresses. The receiver ignores `extra_source_addrs` for these keys and
rejects them in userspace networking mode, where sshd sees loopback.
Rechecks withdraw access when either identity can no longer be verified.
A remote presentation expires with the presenter's grant. A new exchange
replaces that presenter's whole list. Received keys are never republished.

## What tsid enforces

- Remote keys arrive directly from the authenticated publishing node.
  A compromised publisher can present keys for its other eligible devices.
- Each authorized key carries `from=` with its SSH source's tailnet addresses.
  Direct keys may also use locally configured extra source addresses.
- A server that cannot show a recent heartbeat authorizes nothing.
- Capability entries with unknown options are ignored.
- Public keys are parsed strictly: no options or certificates, RSA of at least
  2048 bits, comments sanitised before they reach `authorized_keys`.
- Every peer listens for exchanges and discovery. These endpoints and
  optional metrics bind only to this node's active Tailscale IPs. Userspace
  networking uses 127.0.0.1 for local forwarding. All endpoints require
  a verified, unexpired peer through `WhoIs`. Discovery and key exchange
  share rate limits.
- Discovery and key exchange refuse requests that come from a web page. A
  browser has the same tailnet identity as its device, so agents must connect
  by address, send JSON and carry no `Origin` header.
- With `require_proof`, a node must also sign with the private key of each
  login key it publishes.

## What it does not protect against

- A compromised tailnet admin or policy.
- Root on a granted client: it can use that client's keys from that client.
- Root on a server: it controls sshd anyway.
- Static `authorized_keys` entries, which tsid never touches.

## Privileges

The installer and agent run as the login user. They do not install a
privileged helper or change sshd. A user who can write the account's
`authorized_keys` already controls SSH key access to that account.

The agent replaces only its marked section of `~/.ssh/authorized_keys`
using an atomic rename. OpenSSH enforces `from=` and `expiry-time` on
each managed key. The deadline is `heartbeat_max_age` (10 minutes by
default) after the last heartbeat or the last successful check of that
device, whichever is older, and never later than grant expiry. If a write
fails or the agent stops, the last successful entries may work until their
deadlines. Expiry affects new connections. OpenSSH interprets these
timestamps in local time, so keep the system clock and time zone accurate.
After a time zone change the agent rewrites them within a minute.

The install script and the release host are the root of trust for `curl | sh`.
Releases are signed with keyless cosign and carry build provenance; see
[verifying a download](../README.md#verifying-a-download).

`tsid upgrade` verifies the signed checksum list for the exact version before
it runs the installer, and gives the installer those same verified files. This
protects against changed release files, a compromised download host and an old
release passed off as a new one. It does not protect against someone who can
publish a release from this repository. Sigstore's trusted keys are fetched on
each upgrade, starting from a root of trust built into tsid.

## Reporting

Please report vulnerabilities privately through GitHub's "Report a
vulnerability" button on the repository's Security tab.
