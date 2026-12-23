# Feature coverage

Use this inventory when changing a feature. Each row names tests for the intended
outcome and the behavior to preserve when a prerequisite fails. A single test
can check both. For a focused run, use the test name with its package, for example
`go test ./internal/exchange -run '^TestPolicyGrantTransitions$' -v`.

## Installation and configuration

| Feature | Positive case | Negative or boundary case | Tests |
|---|---|---|---|
| User install and reinstall | Copy the binary, preserve identity and policy mode | Refuse root, wrong login, missing binary or disconnected daemon | `TestUserInstall`, `TestUserInstallGuards` |
| Migration | Adopt a legacy client, keep comments and custom settings | Refuse legacy system installations and clear incompatible grants | `TestAdoptUserConfig`, `TestSystemInstalled`, `TestUserInstallGuards` |
| Paths and defaults | Resolve home, XDG, macOS and system paths | Missing home yields no user state path | `TestUserPaths`, `TestSystemPaths`, `TestDefaults` |
| TOML, roles and overrides | Round-trip durations, paths, targets, capability, proxy, metrics and hooks | Reject unknown fields, invalid users, broad sources and invalid timing or port limits | `TestLoad`, `TestLoadRejects`, `TestPeerConfig`, `TestInstallOverrides` |
| Dry run and manual operation | Show planned actions and run read-only queries | No writes or service changes, no false start when a manager is absent | `TestManualAndDryRun`, `TestDryRunSkipsMutationsButQueries` |
| systemd and launchd | Escape paths, start and stop user jobs, await a new heartbeat | Handle inactive sessions, failed commands, blocked paths and stale heartbeats | `TestUserService`, `TestInstallWithoutServiceFile`, `TestInstallWaitsForNewHeartbeat` |
| Files and external commands | Respect file modes, config symlinks and command output | Surface path conflicts and command failures | `TestRootedFiles`, `TestWriteFileKeepsSymlink`, `TestQueryCommandOutput` |
| Uninstall and purge | Remove managed sections and default state, optionally remove config | Keep identity and custom state, protect files when stop or locking fails | `TestUserInstall`, `TestUninstallPreservesFiles`, `TestPurgeLeavesCustomState` |
| Shell installer | Pass flags and environment through, check archives and signatures, uninstall | Refuse bad checksums, HTTP, failed signature verification and truncated scripts | `TestInstallScript` |

## Agent, network and discovery

| Feature | Positive case | Negative or boundary case | Tests |
|---|---|---|---|
| Agent lifecycle | Hold the writer lock, publish heartbeats, release it on shutdown | Exclude a second writer and leave newer state untouched | `TestPeerHeartbeatAndShutdown`, `TestOnlyOneWriter`, `TestNewerStateLeavesCachesAndAuthorizedKeysAlone` |
| LocalAPI status, socket and diagnostics | Map IDs, names, addresses, tags, expiry, preferences and capabilities | Handle missing state, inaccessible settings, missing peers and daemon errors | `TestLocalSocketOverride`, `TestLocalNodeMapping`, `TestLocalInfo`, `TestLocalMissingState`, `TestLocalWhoIsErrors`, `TestLocalStatusFailure` |
| Network change notifications | Wake on relevant updates and coalesce bursts | Ignore unrelated events, retry failures and reconnect after disconnect | `TestLocalWatch`, `TestWatchReconnectAndCoalesce` |
| Listener scope | Bind local tailnet addresses or userspace loopback, serve and shut down | Reject wildcard, LAN, wrong port and expired identity, close on disconnect | `TestListenAddrs`, `TestListenOnlyOnLocalTailnetIPs`, `TestServerServeAndShutdown`, `TestClientListenersAndDisconnect` |
| Userspace networking | Reach both peers through SOCKS5 and allow explicit forwarded addresses | Reject a proxy refusal and warn about missing forwarded addresses | `TestBidirectionalPeers`, `TestAuthorizedKeysExtraSources`, `TestSOCKSProxyRefusal`, `TestUnhealthyPeer` |
| Discovery and retry | Probe non-target peers, cache versions, refresh and retry | Limit each pass to eight, mark offline or unreachable peers, forget removals | `TestDiscoveryWithoutTargetTag`, `TestDiscoveryBudget` |
| Discovery trust and isolation | Verify the reported identity and keep the private cache intact | Reject an inactive caller or wrong identity, never renew SSH state by probing | `TestDiscoveryPreservesClientState`, `TestDiscoveryRequiresActiveCaller`, `TestDiscoveryRejectsWrongIdentity` |
| Network updates | Reconcile keys on a changed network map | Revoke access after a capability disappears | `TestAgentsEndToEnd`, `TestNodeFingerprint`, `TestTailnet` |
| Outbound targets and retry | Match exact tags or same-owner targets, retry after a new local identity | Back off failures, keep offline targets and prune expired or ineligible hosts | `TestNodeAddresses`, `TestBackoffAndTargets`, `TestNewSelfIdentityResetsBackoff`, `TestTargetEligibility` |

## Exchange and authorization

| Feature | Positive case | Negative or boundary case | Tests |
|---|---|---|---|
| Personal trust | Accept signed keys for the receiver's login | Exclude tagged, shared, expired, unknown or different owners in both identity views | `TestPersonalTrust`, `TestSameOwner`, `TestLocalSharing` |
| Policy account scope | Grant only the publishing account on the installed login | Reject unscoped requests, ignore environment overrides and isolate users on one device | `TestPeerPolicyIsLimitedToInstalledLogin`, `TestRejectUnscopedPublication`, `TestOwnerOnlyAcrossPolicyChanges`, `TestSeparateAccountsOnOneNode` |
| Capability parsing and merging | Normalize options, merge compatible grants independently of order | Reject unsafe options, wildcards and conflicting commands without widening access | `TestEvaluate`, `TestPolicyOrderAndDuplicates`, `TestMergeNeverWidensAccess`, `TestNormalizeOptionRejectsInjection` |
| Identity and rotation | Create, reuse and rotate the dedicated Ed25519 pair | Preserve unrelated, incomplete, mismatched or unsafe files and refuse the retired key | `TestLifecycle`, `TestUnsafeIdentityIsPreserved`, `TestRefuseUnmanagedIdentity`, `TestPersonalRotation` |
| Key ingestion | Parse and deduplicate public keys, sanitize comments, retain good files | Reject options, multiple keys per entry, short RSA keys and certificates | `TestParse`, `TestReadFiles`, `TestSanitizeComment`, `TestReadFilesKeepsGoodKeysOnError`, `TestParseRejectsShortRSA`, `TestRejectCertificate` |
| Proof of possession | Sign via agent or matching file and verify within the clock limit | Reject missing, malformed, stale, wrong-account, wrong-node and wrong-key proofs | `TestLocalAgentAndFileFallback`, `TestSignVerify`, `TestRequireProof`, `TestBadProofRejected` |
| HTTP and protocol | Accept direct JSON requests by IP and optional protocol 2 fields | Refuse browser requests, mismatches, trailing JSON and oversized bodies | `TestBrowserRequestsAreRefused`, `TestV2PolicyRequestCompatibility`, `TestV2PersonalResponseCompatibility`, `TestWireBounds` |
| Peer authentication | Exchange keys and provide a receipt for a verified peer | Reject unknown callers, false node IDs, impostors and expiry during exchange | `TestHappyPath`, `TestUnknownSource`, `TestNodeIDMismatch`, `TestClientRejectsImpostorServer`, `TestClientRechecksServerExpiry` |
| Resource limits | Allow normal requests, key updates and independent peers | Limit excess keys, pending accounts and requests across both endpoints | `TestBadKeysAndHints`, `TestPendingAccountLimit`, `TestRequestFloodIsRateLimited`, `TestDiscoverySharesExchangeLimit` |
| Pending and active grants | Promote a pending key and reapply changed restrictions | Withhold access without a grant, expire pending keys, prevent cross-mode reuse | `TestNoCapability`, `TestPendingNodeGrantedOnPolicyChange`, `TestGrantRemovedAndReadded`, `TestCapabilityNarrowedOnRecheck`, `TestPendingExpires`, `TestPolicyGrantTransitions` |
| Refresh, rotation and revocation | Renew grants and immediately exchange changed keys | Remove expired or departed nodes, prevent an old recheck from undoing a new publication | `TestRefreshKeepsGrantAlive`, `TestTTL`, `TestNodeRemovedAndExpired`, `TestRecheckCannotUndoNewerPublication` |
| Loss of verification | Restore policy access after a successful recheck | Drop unverifiable personal grants and let policy keys lapse despite agent heartbeats | `TestPersonalRecheckRequiresIdentity`, `TestRecheckKeepsGrantsWhileTailscaleStopped`, `TestUnverifiedPolicyGrantLapses` |
| Receipts and publication | Report accepted users and keys, retain the last success | Distinguish rejected keys from exchange failures, report failed writes, stop publishing at shutdown | `TestHappyPath`, `TestBadKeysAndHints`, `TestReceiptAfterFailures`, `TestPublicationFailureAndStop` |

## OpenSSH and persistent state

| Feature | Positive case | Negative or boundary case | Tests |
|---|---|---|---|
| Incoming login | Render scoped keys with addresses, restrictions and expiry | Refuse wrong accounts, wrong sources, stale state and expired keys in real sshd | `TestAuthorizedKeys`, `TestAuthorizedKeysFailsClosed`, `TestRealOpenSSH`, `TestManagedKeyExpires`, `TestHelperRequiresConfiguredLogin` |
| Shadow mode and expiry | Preview collected grants and update expiry after a time zone change | Remove managed keys in shadow mode and cap lifetime by verification, heartbeat and TTL | `TestCLIGrantInspection`, `TestManagedKeys`, `TestExpiryFollowsTimeZoneChange` |
| Managed SSH files | Preflight without writes and update only the marked block | Preserve manual bytes and reject ambiguous markers, links or unsafe permissions | `TestCheckFileIsReadOnly`, `FuzzManagedBlock`, `TestUnsafeSSHFile`, `TestUnsafeSSHDirectory` |
| Client configuration | Select KnownHostsCommand or the older file fallback and scope the dedicated identity | Omit unrelated hosts, avoid duplicate blocks and refuse unsafe config | `TestParseVersion`, `TestSSHConfigByVersion`, `TestIdentitySelection` |
| Host key trust | Normalize names and ports, replace rebuilt hosts and restore cache files | Ignore unverified aliases, malformed keys, stale sources and removed servers | `TestKnownHosts`, `TestServerRebuiltWithNewHostKeys`, `TestHostKeyFilteringAndWithdrawal`, `TestClientCacheRecovery`, `TestCLIKnownHostsSources`, `TestServerLeavesClientForgetsHostKeys` |
| State files | Round-trip schemas, sort records and allow bounded clock skew | Reject corrupt or newer state, discard unscoped approvals, preserve old files on write failure | `TestGrantsRoundTrip`, `TestStateOrdering`, `TestFresh`, `TestStateSchemaCompatibility`, `TestCorruptStateIsAnError`, `TestLegacyGrantsRequireRepublication`, `TestAtomicWriteCrashLeavesOldState`, `TestStateWriteFailures` |

## Operations and upgrades

| Feature | Positive case | Negative or boundary case | Tests |
|---|---|---|---|
| Help, version and dispatch | Print help, aliases and build metadata | Omit absent metadata and route usage errors to stderr with the correct exit code | `TestCLIHelpAndVersion`, `TestBuildDescription`, `TestCLIUsageErrors` |
| `status`, `list` and `why` | Inspect grants, host keys, versions and receipts by user or fingerprint, including JSON where supported | Report no matches, stale state, connection failures and unreadable caches | `TestCLIGrantInspection`, `TestCLIStatusReceipts`, `TestCLIUnreadableState` |
| `authorized-keys`, `known-hosts` and `rotate` | Print eligible entries and replace the managed identity | Omit wrong-login or stale entries and refuse custom key rotation | `TestCLIGrantInspection`, `TestCLIKnownHostsSources`, `TestCLIRotateManagedIdentity`, `TestCLIInvalidConfig` |
| `doctor` | Check daemon, SSH, port, caches, clock and keys | Distinguish warnings from failures and preserve failures in JSON | `TestHealthyPeer`, `TestUnhealthyPeer`, `TestPortProbe`, `TestClientDiagnosticsWithoutLocalAPI`, `TestCLIDoctorReportsFailures` |
| `debug status`, `whois` and `watch` | Report local state, capabilities and change events | Surface unknown nodes, invalid commands and status errors | `TestCLIDebug`, `TestCLIUsageErrors` |
| Audit and agent logs | Record grant history, rotate bounded logs and suppress repeated key warnings | Protect unrelated files, preserve failed rotations and keep deciding when logging fails | `TestAudit`, `TestAuditSizeIsBounded`, `TestTrimLog`, `TestKeyReadWarnings`, `TestAuditRotationFailure`, `TestAuditFailureDoesNotBlockDecisions` |
| Commands and webhooks | Deliver matching JSON and environment values in order, drain on close | Ignore disabled or late events, drop overflow and continue after command or HTTP failures | `TestCommandAndWebhook`, `TestDisabled`, `TestSlowHookDropsOverflowAndDrains`, `TestHookFailuresDoNotStopDelivery` |
| Prometheus metrics | Expose grants, hosts, counters and heartbeat ages to verified peers | Exclude pending grants and discovery-only peers, handle missing state and deny unknown or expired callers | `TestMetrics`, `TestExchangeCounters`, `TestMetricsRoutingAndMissingState`, `TestClientListenersAndDisconnect` |
| Release selection and `upgrade --check` | Select the newest compatible stable release or honor an explicit pin without running the installer in check mode | Require a pin for rollbacks and reject wrong tags, legacy installers and insecure mirrors | `TestUpgradeSelectsNewestCompatibleRelease`, `TestUpgradeFromMirror`, `TestUpgradePreservesFlagsAndOverridesEnvironment`, `TestUpgradeRejectsIncompatibleInstaller`, `TestUpgradeRequiresHTTPS` |
| Release downloads | Follow HTTPS redirects and accept files at the size limit | Stop redirect loops, failed downloads and oversized files | `TestUpgradeDownloadLimits` |
| Release verification and installation | Verify the signed manifest and install those exact files | Reject tampering, missing signatures, wrong tags and ambiguous hashes before execution | `TestVerifyManifest`, `TestCheckFile`, `TestUpgradeInstallsTheVerifiedFiles`, `TestUpgradeRunsNothingUnverified` |
| Rolling upgrades | Exchange, log in both ways and rotate across release tags | Refuse retired keys and unsupported protocols while retaining legacy discovery fallback | `TestMixedVersions`, `TestBidirectionalPeers`, `TestV2PersonalResponseCompatibility`, `TestLegacyServerStillExchanges` |

## How to check changes

Run the [regular and end-to-end suites](development.md) for the commands above.
`TestMixedVersions`, `TestBidirectionalPeers`, `TestPersonalRotation` and
`TestTailnet` require the end-to-end harness. It runs local Headscale, two
userspace daemons and OpenSSH. The regular suite uses temporary homes, simulated
service managers, local HTTP fixtures and a recorded signed release.
See [platform limits](development.md#behaviour-learned-from-testing) before
drawing conclusions about installed systems.

CI runs five fuzz targets. `FuzzEvaluate` checks policy output and `FuzzParse`
round-trips accepted public keys. `FuzzDecodeRequest` and `FuzzDecodeResponse`
check message limits and required identities. `FuzzManagedBlock` checks
repeatable SSH edits and preservation of manual text.

`TestPolicyGrantTransitions` checks nine operations from each of three states
against the Go implementation, including a reload and the keys visible to SSH.
`TestRecheckCannotUndoNewerPublication` places a rotation inside an outstanding
lookup. These are bounded checks. Revisit a TLA+ model if grants acquire multiple
independent writers or a distributed revocation protocol. A useful first
property would be that a delayed update cannot restore a revoked key without
fresh authorization.
