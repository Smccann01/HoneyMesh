# HoneyMesh

HoneyMesh 2.3.6 Iron Hive release candidate source code. The GitHub release is a **prerelease**; production rollout is a separate decision.

Download the Linux packages, operator manual, source archive, checksums, and test report from the [2.3.6 release candidate](https://github.com/Smccann01/HoneyMesh/releases/tag/v2.3.6-rc1).

The packaged daemon runs as the dedicated `honeymesh` system user through `systemd`. Linux kernel 5.8 or newer is required for its bounded BPF capabilities. Read [MANUAL.md](MANUAL.md) for installation, migration, service handover, and rollback instructions.

## Build and verify

```sh
go test ./...
go build ./...
```

Package build and verification scripts are in `tools/`. The [2.3.6 test and security report](docs/releases/2.3.6-rc1/TEST-AND-SECURITY-REPORT.md) records the package, upgrade, native ARM64, vulnerability, reboot, and certificate checks. See [ARCHITECTURE.md](ARCHITECTURE.md) for architecture.

Production signing keys, credentials, and runtime configuration are not included in this repository.
