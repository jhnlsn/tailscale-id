# Original tsid build plan

> Historical design. The current [installation guide](README.md) and
> [configuration reference](docs/configuration.md) supersede the separate
> client and server setup described here.

`tsid` is a small agent that distributes SSH keys between nodes on a tailnet, so plain OpenSSH works across the tailnet without Tailscale SSH and without a central key server. Access is defined in the tailnet policy file. Each node enforces it with standard `sshd`.

The repository is `github.com/jhnlsn/tailscale-id` and the binary is `tsid`.

---

## 1. Goals and scope

**Goals**
- Laptops and servers on a tailnet publish their SSH login keys. Servers accept them for the local accounts the tailnet policy allows.
- Servers publish their SSH host keys. Clients trust them automatically, so there is no trust-on-first-use (TOFU) prompt.
- There is no central server or key database, and no single point of failure in tsid itself.
- Standard OpenSSH stays in charge of SSH: your `sshd_config`, your logs, your tooling.
- Installation is a single `curl | sh` command, so it suits cloud-init and images.

**Non-goals**
- tsid does not check whether the tailnet itself is secure. It trusts the tailnet (section 2).
- It does not replace the tailnet's access control. It reads that policy and does not define its own.
- It does not support Windows in v1.

---

## 2. Trust model

tsid **trusts the tailnet**. Locking down the tailnet is the tailnet manager's job: device approval, key expiry, Tailnet Lock, ACLs. tsid inherits whatever protection they configure.

What tsid relies on from the tailnet:

| Assurance | Source |
|---|---|
| A connection from a tailnet IP comes from the node that owns that IP | WireGuard, together with the netmap |
| Who that node is: stable node ID, owning user, tags | LocalAPI `WhoIs` |
| Which nodes are members right now, and which have expired | LocalAPI `Status` and the IPN bus |
| Who may reach whom, and which local users they may log in as | Tailnet policy grants: the network rules plus an **app capability** |

Consequences for the design:

- **There is no quorum and no gossip.** Every node asks its own `tailscaled`, which has the authoritative answer. Other nodes have nothing to add.
- **Keys are accepted only over a direct connection from the node that owns them.** Records are never relayed, so a compromised node can't vouch for anyone else.
- **Messages are not signed in v1.** The tailnet already authenticates every connection, and because nothing is relayed, signatures would add no protection.
- Whoever controls the tailnet can grant SSH access by adding a node and a grant. tsid accepts this on purpose. If the manager enables Tailnet Lock, tsid inherits that protection.

---

## 3. How it works

### 3.1 Roles

- **Client** (laptops, and servers that SSH elsewhere): publishes login keys and collects host keys.
- **Server** (machines running sshd): accepts login keys and publishes host keys.
- A server always includes the client role, so servers can SSH to each other when the policy allows it.

### 3.2 Policy lives in the tailnet policy file

```json
"grants": [
  {
    "src": ["group:ops"],
    "dst": ["tag:server"],
    "ip":  ["tcp:22", "tcp:7843"],
    "app": {
      "github.com/jhnlsn/tailscale-id/cap/ssh": [
        { "users": ["ops", "deploy"] }
      ]
    }
  },
  {
    "src": ["tag:ci"],
    "dst": ["tag:deploy-target"],
    "ip":  ["tcp:22", "tcp:7843"],
    "app": {
      "github.com/jhnlsn/tailscale-id/cap/ssh": [
        { "users": ["deploy"], "options": ["no-pty", "no-agent-forwarding"] }
      ]
    }
  }
]
```

The grant does two jobs. It opens port 22 for SSH and port 7843 for tsid in the same direction, and it tells the server which local users this source may log in as.

The capability value is a JSON object:

| Field | Type | Meaning |
|---|---|---|
| `users` | list of strings, required | Local accounts the source may log in as. `root` is allowed only if listed explicitly. Wildcards are not supported in v1. |
| `options` | list of strings, optional | `authorized_keys` options, from an allowlist: `no-pty`, `no-agent-forwarding`, `no-port-forwarding`, `no-X11-forwarding`, `command="..."`. Anything else is rejected and logged. |

**When several grants apply to the same source,** follow Tailscale's guidance and use the most permissive result. Users are combined. For each user, if any entry grants that user without options, there are no options. Otherwise the options from the matching entries are intersected.

The capability name must be under a namespace you control. The default is the project's GitHub path, `github.com/jhnlsn/tailscale-id/cap/ssh`, so no separate domain is needed. It's configurable.

### 3.3 The exchange: the client connects to the server

The client always starts the exchange, in the same direction as SSH. It works with ordinary ACLs that allow laptop → server and never server → laptop.

```
client                                     server (tailnet IP:7843)
  │  POST /v1/exchange                       │
  │  { proto: 2, node_id, account, login_keys[] }│
  │ ───────────────────────────────────────► │ WhoIs(remote addr)
  │                                          │  - node_id matches?
  │                                          │  - node not expired?
  │                                          │  - intersect CapMap[cap] with the account
  │                                          │ store grant, write state
  │ ◄─────────────────────────────────────── │
  │  { proto: 2, node_id, host_keys[],       │
  │    names[], receipt: { accepted_users,   │
  │    rejected: [{key, reason}] } }         │
  │ WhoIs(server IP) → node_id matches?      │
  │ store host keys for names + IPs          │
```

- **Login keys:** for each key, the client sends the public key, a comment, and an optional `user_hint` used only for display.
- **Host keys:** the server sends the public halves of `/etc/ssh/ssh_host_*_key.pub`.
- **Names:** the server's MagicDNS short name, its FQDN, and its tailnet IPs. The client checks these against its own `Status` view and doesn't simply take the server's word for them.
- **Receipt:** tells the client exactly what was accepted and why anything was rejected, for example "no tsid capability for this source", "user `root` not granted", or "option not allowed". `tsid status` shows these receipts.

### 3.4 When exchanges happen

**On the client:**
- When the agent starts.
- When a **new matching peer appears** in the netmap (IPN bus watch). This is how a freshly booted server gets keys within seconds.
- When a peer's node key or addresses change.
- When a login key file changes.
- Every 30 minutes, to refresh.

**Which peers the client contacts:** online peers with tags in `targets` (default `["tag:server"]`). Peers that don't answer on 7843 are backed off exponentially.

### 3.5 How revocation works on the server

The server re-checks its stored grants on **every netmap change**, so access follows the tailnet within seconds. For each stored node it re-runs `WhoIs`, and the grant is dropped at once if:
- the node has left the netmap,
- the node is expired, or
- the capability is gone or has been reduced.

Grants also have a **TTL**, 24 hours by default. A grant that hasn't been refreshed by an exchange in that time is dropped. This limits how long stale access can last if the server can't reach the control plane.

Offline nodes that are still in the netmap keep their grants until the TTL runs out.

### 3.6 sshd integration (server)

The drop-in file `/etc/ssh/sshd_config.d/10-tsid.conf`:

```
AuthorizedKeysCommand /usr/local/bin/tsid authorized-keys %u
AuthorizedKeysCommandUser tsid
```

`tsid authorized-keys <user>`:
- Reads `/var/lib/tsid/state.json` only. It makes no network or LocalAPI calls, so it's fast and predictable.
- Prints one line per key granted for `<user>`:
  `from="100.x.y.z,fd7a:115c:a1e0::…",<options> ssh-ed25519 AAAA… tsid:<node-name>:<stable-id>`
- The `from=` option means a key only works from the tailnet IPs of the node that owns it.
- **Fails closed:** if the agent's heartbeat in the state file is older than 10 minutes, it prints nothing and logs a warning.
- Static `authorized_keys` files keep working, which gives a break-glass path. sshd checks both.

### 3.7 ssh integration (client)

The drop-in file `/etc/ssh/ssh_config.d/50-tsid.conf`, or a block in `~/.ssh/config` for an install without root:

```
Host *.<tailnet>.ts.net 100.*
  KnownHostsCommand /usr/local/bin/tsid known-hosts %H
```

- `tsid known-hosts <host>` reads the client state and prints host key lines for that name or IP.
- An unknown host prints nothing, so ssh falls back to normal known_hosts behaviour.
- OpenSSH older than 8.5 has no `KnownHostsCommand`. There, the agent maintains a managed file referenced by `GlobalKnownHostsFile` or `UserKnownHostsFile`.

### 3.8 Login keys

| Node type | Keys published |
|---|---|
| Laptop | The user's keys, by default `~/.ssh/id_ed25519.pub` and `~/.ssh/id_ecdsa.pub` if they exist. Configurable, including keys on hardware tokens. |
| Server | None by default. Set `login_keys` in config to let a service account on the server SSH elsewhere. |

Login keys are never generated automatically for people.

---

## 4. Installation

### 4.1 The one-liner

```sh
# Server (runs sshd): needs root
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sudo sh -s -- --server

# Laptop / client: run as yourself; the script uses sudo only for the binary
curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sh -s -- --client
```

The script is served as a release asset, so a pinned version is just a different URL:
`…/releases/download/v0.3.0/install.sh`.

Everything is hosted on GitHub: source, builds, release assets and the install script. There's no separate domain or server to run (section 7.1).

**For Go users:** `go install github.com/jhnlsn/tailscale-id/cmd/tsid@latest`, then `sudo tsid install --server` (or `tsid install --client`). The binary from `go install` lives in `~/go/bin`, which sshd won't accept for `AuthorizedKeysCommand`. So when `tsid install` runs from a path that isn't owned by root, it first copies itself to `/usr/local/bin/tsid` (owned by root, mode `0755`).

**Flags** (each one can also be set with an environment variable, which suits cloud-init):

| Flag | Env | Meaning |
|---|---|---|
| `--server` / `--client` | `TSID_ROLE` | Role. If missing, the script picks `server` on Linux with sshd present and `client` otherwise, and prints its choice. |
| `--version vX.Y.Z` | `TSID_VERSION` | Pin a version. Defaults to the version the script was released with. |
| `--shadow` | `TSID_SHADOW=1` | Run the agent and collect grants without connecting sshd (section 5). |
| `--targets tag:a,tag:b` | `TSID_TARGETS` | Which peers the client contacts. |
| `--dry-run` | `TSID_DRY_RUN=1` | Print every action without doing it. |
| | `TSID_BASE_URL` | Download from somewhere other than GitHub Releases. Used by CI to test snapshot builds and by air-gapped mirrors. |
| `--uninstall` | | Run `tsid uninstall`. |

### 4.2 What `install.sh` does

The script stays small and does only what has to happen before the binary exists. All the real setup is in `tsid install`, which is written in Go and tested.

1. Wraps everything in a `main()` that runs only on the last line, so a partial download can't run half a script.
2. Is POSIX `sh`, so it works on busybox, dash, and macOS. It needs `curl` or `wget`, `tar`, and `sha256sum` or `shasum`.
3. Detects the OS (`linux`, `darwin`; `freebsd` later) and architecture (`amd64`, `arm64`, `armv7`).
4. Checks that `tailscale` is installed and logged in. If not, it stops and points to Tailscale's install docs. It never installs Tailscale itself.
5. Downloads `tsid_<ver>_<os>_<arch>.tar.gz` and `checksums.txt` from GitHub Releases and checks the SHA-256.
6. If `cosign` is on the system, it also verifies the signature on `checksums.txt`. If not, it prints how to do so.
7. Installs the binary to `/usr/local/bin/tsid` with root as owner and mode `0755`. sshd requires this for `AuthorizedKeysCommand`.
8. Runs `tsid install --server|--client [flags]`. For the client role, that step runs as the invoking user (`$SUDO_USER` if the script is run under sudo).
9. Prints the output of `tsid doctor` and the next steps.

**Running it again upgrades in place.** The binary is replaced, the service restarted, and the config left untouched.

**Supply-chain note.** With `curl | sh`, the script and the release host are the root of trust. The checksum mainly catches corruption, and it catches a tampered binary only when the signature is also verified. To reduce the risk:
- only HTTPS URLs are used
- immutable releases are turned on where GitHub offers them, so published assets can't be swapped
- there are signed checksums and GitHub artifact attestations (`gh attestation verify`)
- `--dry-run` shows what will happen
- the docs show how to download, read, and then run the script

### 4.3 What `tsid install --server` does

The steps run in this order, and each can be repeated safely:

1. Checks preconditions:
   - root
   - LocalAPI reachable and `BackendState == Running`
   - `sshd` present, with its version detected
   - no existing `AuthorizedKeysCommand` configured, or it stops and explains
2. Creates the `tsid` system user (no login shell) and `/var/lib/tsid` (mode `0750`, owned by `tsid`).
3. Writes `/etc/tsid/config.toml` with defaults if it doesn't exist yet.
4. Writes the sshd drop-in from section 3.6.
   - If sshd has no `Include sshd_config.d`, adds a marked block (`# BEGIN tsid` … `# END tsid`) to `sshd_config`.
   - `--shadow` skips this step.
5. Runs `sshd -t`. If it fails, removes the drop-in, restores the previous file, and stops.
6. Reloads sshd with `systemctl reload ssh` or `sshd`, or `launchctl` on macOS. It reloads rather than restarts, so open sessions survive.
7. Installs the service:
   - **systemd:** `tsid.service` with `User=tsid`, `After=tailscaled.service`, `Wants=tailscaled.service`, `Restart=always`, `StateDirectory=tsid`, `ProtectSystem=strict`, `NoNewPrivileges=yes`.
   - **macOS:** `/Library/LaunchDaemons/dev.tsid.agent.plist`.
8. Also runs the client setup (section 4.4), at system level.
9. Starts the service and waits up to 15 seconds for the first heartbeat.
10. Runs `tsid doctor`.

### 4.4 What `tsid install --client` does

1. Writes the config to `~/.config/tsid/config.toml`, or `/etc/tsid/config.toml` as part of a server install.
2. Installs the ssh client drop-in from section 3.7.
   - The system drop-in needs sudo.
   - With `--user-only`, it writes a marked block in `~/.ssh/config` instead.
3. Installs a per-user service:
   - macOS: a LaunchAgent at `~/Library/LaunchAgents/dev.tsid.agent.plist`
   - Linux desktop: a `systemd --user` unit with `loginctl enable-linger` offered
4. Starts the service, runs its first exchange round, and prints the receipts.

### 4.5 `tsid uninstall`

1. Stops and removes the services.
2. Removes the drop-ins and marked blocks.
3. Runs `sshd -t` and reloads sshd.
4. Removes the state, the config (only with `--purge`), and the `tsid` user.

Static `authorized_keys` files are never touched, so access through them survives an uninstall.

### 4.6 New machines (cloud-init)

```yaml
runcmd:
  - curl -fsSL https://tailscale.com/install.sh | sh
  - tailscale up --authkey "${TS_AUTHKEY}" --advertise-tags=tag:server
  - curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sh -s -- --server
```

Clients notice the new peer on the IPN bus and push their keys to it straight away, so ops can SSH in within seconds of boot.

---

## 5. Rolling out to an existing fleet

The first install has to use whatever access you already have: SSH, Tailscale SSH, or config management.

1. **Policy.** Add the grant with the app capability and `tcp:7843`. Nothing changes yet.
2. **Admin laptops.** Install with `--client`. Keys are published, but nothing uses them yet.
3. **Canary server in shadow mode.** Install with `--server --shadow`. The agent collects grants, but sshd isn't connected. Check that `tsid authorized-keys ops` and `tsid list` show what you expect.
4. **Turn the canary on.** Run `tsid install --server` again without `--shadow`. Keep a session open, then SSH in with a key that is *not* in the static `authorized_keys`.
5. **The rest of the fleet,** in batches by tag. The same one-liner works in Ansible, SSM, or `for host in …; ssh`.
6. **Cleanup, optional.**
   - Cut the static `authorized_keys` down to one break-glass key.
   - Turn off Tailscale SSH on each server with `tailscale set --ssh=false`.
   - Remove the `ssh` rules from the policy file.

**Lockout risk is low.** `AuthorizedKeysCommand` only adds keys, so static keys keep working. Granting more access than intended is the bigger risk, and that's what shadow mode is for.

---

## 6. Operations

**CLI surface**

| Command | Purpose |
|---|---|
| `tsid agent` | The daemon, run by the service manager |
| `tsid status` | Role, heartbeat, peers contacted, receipts (accepted and rejected, with reasons) |
| `tsid list` | Grants held on a server, host keys held on a client |
| `tsid why <fingerprint\|user>` | Explains why a key has access: which node, which grant capability, when it was last refreshed, when it expires |
| `tsid doctor` | Checks the items listed below |
| `tsid authorized-keys <user>` | Called by sshd |
| `tsid known-hosts <host>` | Called by ssh |
| `tsid install` / `uninstall` / `version` | Lifecycle |

**What `tsid doctor` checks**
- LocalAPI is reachable
- the backend is running
- the sshd drop-in is active (from `sshd -T`)
- the binary is owned by root
- the port is reachable from a peer
- the heartbeat is fresh
- Tailscale SSH is off (warning only)
- Tailnet Lock status (shown for information)
- clock skew

**Logging and audit**
- Structured logs go to journald or unified logging.
- An append-only `/var/lib/tsid/audit.jsonl` records every grant added, refreshed, dropped, or rejected, with the reason and the `WhoIs` evidence behind it.

**Metrics:** optional Prometheus endpoint on the tailnet IP only, covering grants, exchanges, rejections, and heartbeat age.

**Hooks:** optional command or webhook when a grant is added or dropped.

**Upgrades:**
- Re-run the one-liner, or `tsid upgrade`, which follows the same path.
- The wire protocol carries a version number. Protocol v2 requires the publishing process account. Both ends must use v2 so a v1 server cannot ignore account scope.

**Failure behaviour**

| Situation | Behaviour |
|---|---|
| Agent down on a server | `authorized-keys` uses the state file until its heartbeat is 10 minutes old, then fails closed. Static keys still work. |
| Control plane unreachable | Existing grants hold until their TTL. Clients can still run exchanges with peers they can reach. |
| Server rebuilt with new host keys | Its next exchange carries the new keys, and clients replace them for that node ID. |
| Node removed from tailnet | Its grants are dropped on the next netmap update, within seconds. |
| Compromised client node | It can only present its own keys, which are limited to its own IPs and its granted users. Removing it from the tailnet revokes it everywhere. |

---

## 7. Technology

- **Language: Go.**
  - `tailscale.com/client/local` is the first-party LocalAPI client (`Status`, `WhoIs` with `CapMap`, `WatchIPNBus`). It handles how each OS reaches `tailscaled`.
  - `golang.org/x/crypto/ssh` parses SSH keys.
  - Builds produce static binaries for every target.
  - The Rust library `tailscale-rs` is experimental and runs as its own node rather than talking to the system `tailscaled`.
- **Transport:** HTTP/1.1 with JSON on `tcp:7843`, bound only to the node's tailnet IPs, with no TLS because WireGuard already encrypts. Requests are limited to 64 KiB and rate-limited per node. Any request whose source `WhoIs` can't identify is rejected.
- **Storage:** JSON state files written atomically (write a temp file, `fsync`, rename).
- **Config:** TOML.
- **Build, CI and releases:** all on GitHub (section 7.1).

**Repository layout**

```
cmd/tsid/              main + subcommands (cobra or stdlib flag)
internal/tailnet/      LocalAPI wrapper: status, whois+caps, IPN bus watch
internal/policy/       capability parsing and merge rules
internal/exchange/     wire types, server handler, client loop, receipts
internal/store/        state files, heartbeat, atomic writes, audit log
internal/sshd/         authorized_keys rendering, sshd drop-in, sshd -t/reload
internal/sshclient/    known_hosts rendering, ssh drop-in
internal/service/      systemd + launchd install/uninstall
internal/doctor/       checks
scripts/install.sh
deploy/                cloud-init + Ansible examples
test/e2e/              docker-compose tailnet tests, installer matrix
.goreleaser.yaml
.github/workflows/     ci.yml, e2e.yml, installer.yml, release.yml
.github/dependabot.yml
```

### 7.1 Building and releasing on GitHub

Everything is built, tested, signed and hosted on GitHub. Nothing runs on infrastructure of your own.

- **Repository:** `github.com/jhnlsn/tailscale-id`. That is also the Go module path and the namespace for the capability name.
- **Release assets:** the binaries, `checksums.txt`, the signatures and `install.sh` are attached to GitHub Releases. The install URL is `https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh`.
- **Homebrew (later):** a tap repository, `jhnlsn/homebrew-tailscale-id`, updated by goreleaser at release time.

**Workflows (GitHub Actions)**

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | every push and pull request | `go vet`, `golangci-lint`, `go test -race ./...`, `shellcheck` and `shfmt` on `install.sh`, and a snapshot cross-build of every target (`goreleaser build --snapshot`) |
| `e2e.yml` | pushes to `main`, nightly, and on request | Docker compose tailnet tests (section 9) against a dedicated test tailnet |
| `installer.yml` | pull requests touching `scripts/`, `internal/service/`, `internal/sshd/` or `internal/sshclient/`; nightly | Installer matrix: Linux distributions in containers plus a `macos-latest` runner. Each run installs the snapshot build through `install.sh`, pointed at the workflow's own artifacts with `TSID_BASE_URL`. |
| `release.yml` | pushed tags `v*` | Runs goreleaser: builds the tarballs and `checksums.txt`, signs `checksums.txt` with keyless cosign, adds build-provenance attestations, attaches `install.sh` with the version filled in, publishes the release, and updates the tap. |

**Version in the installer:** the `install.sh` in the repo contains a placeholder version. `release.yml` replaces it with the tag before uploading, so each release's script installs that release by default.

**Secrets:** tailnet tests need a Tailscale OAuth client allowed to mint ephemeral auth keys tagged `tag:tsid-ci`. Store `TS_OAUTH_CLIENT_ID` and `TS_OAUTH_SECRET` in a GitHub environment called `e2e`, with required reviewers. GitHub doesn't pass secrets to pull requests from forks, so the e2e and installer jobs run for fork PRs only after a maintainer approves them. The tap needs a fine-grained token, `HOMEBREW_TAP_TOKEN`, limited to the tap repository.

**`release.yml` permissions:**
- `contents: write` to publish the release
- `id-token: write` for keyless cosign signing
- `attestations: write` for build provenance

**Users can check a download two ways:**

```sh
gh attestation verify tsid_<ver>_linux_amd64.tar.gz --repo jhnlsn/tailscale-id

cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/jhnlsn/tailscale-id/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`install.sh` runs the cosign check when `cosign` is installed.

**Repository settings:**
- Protect `main`: pull requests must pass `ci.yml` before merging.
- Protect `v*` tags so only maintainers can create them.
- Turn on immutable releases if the repository offers it, so published assets can't be replaced.
- Pin third-party actions to commit SHAs. Dependabot keeps Go modules and actions up to date.
- The version, commit and date are embedded in the binary through goreleaser `ldflags` and shown by `tsid version`.

---

## 8. Milestones

### M0: spike (2–3 days)

Prove the Tailscale integration before building on it.

- `WhoIs` from Go returns `CapMap` for a test grant, and the direction is correct: src → dst as seen by the dst.
- The IPN bus watch delivers peer add, remove, and change events.
- LocalAPI access works **without root** on Linux.
- LocalAPI access works on macOS with each Tailscale variant: App Store, standalone, and open-source `tailscaled`.
- `tailscaled` in userspace-networking mode in a container forwards inbound tailnet TCP to the agent, which the e2e tests need.

**Exit:** a short write-up of what worked, with any changes to this plan.

### M1: core exchange

- The GitHub repository with `ci.yml`, branch protection and Dependabot, set up first so every change is tested from the start.
- The `internal/tailnet`, `policy`, `exchange`, and `store` packages.
- The agent can run as server and client in the foreground.
- `status` and `list` commands.
- Unit tests for capability merging, receipts, and state round-trips.

**Exit:** two nodes on a test tailnet exchange keys, and a server's state reflects the grant.

### M2: SSH integration (first usable build)

- `authorized-keys` with `from=` and options, and failing closed.
- `known-hosts`.
- Revocation driven by netmap changes, and the TTL.

**Exit:** SSH from a laptop to a server works with no static key and no TOFU prompt, and removing the grant revokes access within seconds.

### M3: installer and first release (v0.1)

- `install.sh`.
- `tsid install` and `uninstall` for both roles.
- systemd and launchd services.
- Shadow mode.
- `doctor`.
- `release.yml`, `installer.yml` and `e2e.yml` on GitHub Actions: goreleaser with checksums, cosign signatures and attestations, plus the test tailnet secrets in the `e2e` environment.

**Exit:** the one-liner installs, upgrades, and uninstalls cleanly on the installer test matrix (section 9).

### M4: operations (v0.2)

- `why`, the audit log, metrics, and hooks.
- Example cloud-init setup and Ansible role.
- Rollout guide.

### M5: hardening (v1.0)

- Fuzzing the wire decoders and the capability parser.
- The full e2e adversarial suite.
- FreeBSD support.
- Optional proof that a client holds the private key for each login key it publishes, via a signed challenge.
- Documentation site.

### Later

- Windows (PowerShell installer, Windows OpenSSH).
- Hardware-backed keys.
- `.deb` and `.rpm` packages from goreleaser, attached to GitHub Releases, and the Homebrew tap.

---

## 9. Testing

### Unit tests

- Capability parsing and merging: multiple grants, option intersection, `root` handling, unknown options.
- Rendering of `authorized_keys` and `known_hosts` lines.
- State behaviour:
  - TTL expiry
  - heartbeat staleness, which must fail closed
  - atomic writes with a crash in the middle

### E2E tests

Docker compose with N containers. Each runs `tailscaled` (userspace networking), `sshd`, and `tsid`, and joins a dedicated test tailnet with ephemeral, tagged auth keys. GitHub Actions mints them through the Tailscale OAuth client stored in the `e2e` environment (section 7.1). Check whether Headscale supports app capabilities; if it does, it could serve as a tailnet for local runs.

**Scenarios:**
- happy path
- the grant removed, then re-added
- a node removed from the tailnet
- a node's key expired
- the agent killed, which must fail closed after 10 minutes
- a server rebuilt with new host keys
- a client sending a `node_id` that doesn't match `WhoIs`
- an oversized request
- a request flood
- `root` not granted
- an unknown option in the capability

### Installer test matrix

- **Distributions:** Debian 12, Ubuntu 22.04/24.04, Fedora, Rocky 9, Alpine (busybox `sh`), Arch, and macOS on a GitHub runner.
- **Install paths:** fresh install, re-install (idempotency), upgrade, `--shadow` followed by full install, and uninstall.
- **After every run:** `sshd -t` passes and an existing session survives.

---

## 10. Open questions (resolved)

1. **GitHub owner:** `jhnlsn`.
2. **Default `targets`:** `["tag:server"]`.
3. **Grant TTL default:** 24 hours.
4. **macOS as an SSH server:** supported in code; not yet tested on a real install.
5. **Windows:** out of scope for v1.

License: Apache-2.0.

---

## 11. Changes made while building

Where the code differs from the sections above, the code and `docs/` are right.

- **ssh stanza (3.7):** `Host *` rather than `Host *.<tailnet>.ts.net 100.*`, so short MagicDNS names work. `tsid known-hosts` prints nothing for hosts it doesn't know.
- **Revocation (3.5):** servers also re-run `WhoIs` every 5 seconds, because a change to a capability's value alone may raise no IPN bus event.
- **Pending nodes:** a server remembers keys from a node that has no grant yet, so adding a grant takes effect in seconds.
- **New settings:** `socks5` and `extra_source_addrs` (userspace `tailscaled`), `require_proof` and `prove_keys` (proof of possession), `listen`.
- **sshd drop-in:** `10-tsid.conf` (3.6 said `50-`). Where systemd's `userdbctl` is already the `AuthorizedKeysCommand` (Arch Linux), install keeps it and chains tsid after it with `--chain` instead of refusing.
- **SELinux:** install adds a file-context policy module for the state directory; without it sshd cannot read the state.
- **Images and containers:** if systemd is present but not running, install enables the unit and succeeds.
- **Signatures (7.1):** cosign v3 Sigstore bundle (`checksums.txt.sigstore.json`).
- **E2E (9):** Headscale supports app capabilities, so e2e uses it instead of a test tailnet. No `e2e` environment or Tailscale OAuth secrets are needed, and there is no Docker compose: `scripts/e2e.sh` runs the processes directly.
- **Installer tests (9):** distribution containers plus booted GitHub runners (systemd) in `installer.yml`. macOS gets a dry-run smoke test only.
- **Packages:** `.deb`, `.rpm` and `.apk` install to `/usr/local/bin`.

## Status (2026-12-14)

M0 to M5 and the packaging items from "Later" are implemented. Not done or not verified:

- CI, end-to-end and installer workflows pass on GitHub Actions. The release workflow has not run and no release exists, so the one-line install URL does not work yet.
- Not tested against Tailscale's hosted control plane (tests use Headscale).
- Not tested: a macOS server install, the Mac App Store Tailscale variant, FreeBSD at run time, armv7 at run time. Arch Linux is tested in a container only.
- Newer OpenSSH also creates an `ssh-mldsa44-ed25519` host key, which tsid does not distribute. Logins use the ed25519 key, and the agent logs a warning.
- Repository settings (branch and tag protection, immutable releases, Pages) and the Homebrew tap are not set up.
