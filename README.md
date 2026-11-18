# HoneyMesh

HoneyMesh 2.3.6 Iron Hive release candidate source code. The GitHub release is a **prerelease**; production rollout is a separate decision.

The current source permits free local ENFORCE/LOCKDOWN modes and scoped operator grants. TEST remains the initial mode. Self-hosted Exchange enrollment uses an admin-issued, one-use token and explicit opt-in; community feed records are observation-only. Direct mesh participation is also available without a paid license when the operator configures a shared cluster ID, explicit mutual TLS trust, and mesh opt-in. Peers still sign defense signals, and local policy decides enforcement. These source changes have not been packaged or VM-qualified for a public release.

Download the AMD64 package-lifecycle candidate from [2.3.6-rc3](https://github.com/Smccann01/HoneyMesh/releases/tag/v2.3.6-rc3). The [rc3 release notes](docs/releases/2.3.6-rc3/RELEASE-NOTES.md) document the install/remove and upgrade checks. The [2.3.6-rc2 release](https://github.com/Smccann01/HoneyMesh/releases/tag/v2.3.6-rc2) retains the measured three-node federation proof. The rc2 package fixed the federation trust-lock deadlock and accepts licenses from the updated [license generator](tools/license-keygen/README.md).

The packaged daemon runs as the dedicated `honeymesh` system user through `systemd`. Linux kernel 5.8 or newer is required for its bounded BPF capabilities. Read [MANUAL.md](MANUAL.md) for installation, migration, service handover, and rollback instructions.

## Build and verify

```sh
go test ./...
go build ./...
```

Package build and verification scripts are in `tools/`. The [rc2 protocol test report](docs/releases/2.3.6-rc2/protocol-amd64-3node/TEST-REPORT.md) records three-node AMD64 federation and TCP, UDP, and ICMP checks. The [rc1 test and security report](docs/releases/2.3.6-rc1/TEST-AND-SECURITY-REPORT.md) records earlier package, upgrade, native ARM64, vulnerability, reboot, and certificate checks; Arm64 was not rebuilt or retested for rc2. See [ARCHITECTURE.md](ARCHITECTURE.md) for architecture.

The source-level [enforcement decision API candidate](docs/ENFORCEMENT_DECISION_API.md) adds authenticated exact-IP explanation, a read-only operator-grant scope preview, and bounded UEE reconciliation history. It requires a newly signed agent build and host validation before customer use.

Production signing keys, credentials, and runtime configuration are not included in this repository.

# Automatic local detection TTL

`security.automatic_ban_ttl_seconds` controls the lifetime of new local detector grants, including trap, watchdog, scan, and fingerprint detections. The default is 900 seconds (15 minutes); an explicit value must be between 30 and 86,400 seconds. Invalid values stop startup with a configuration error. This setting does not change manual, application, trusted mesh, or Exchange grants. A TEST-mode detection records evidence without applying a ban. Existing grants retain their recorded expiration when the setting changes.
