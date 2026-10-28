# HoneyMesh

HoneyMesh 2.3.3 Iron Hive source code. The current GitHub release is a **prerelease** while installation and upgrade checks on supported hosts remain open.

Download the Linux packages, operator manual, source archive, and checksums from the [2.3.3 release candidate](https://github.com/Smccann01/HoneyMesh/releases/tag/v2.3.3-rc1).

## Build and verify

```sh
go test ./...
go build ./...
```

Package build and verification scripts are in `tools/`. See [MANUAL.md](MANUAL.md) for operation and [ARCHITECTURE.md](ARCHITECTURE.md) for architecture.

Production signing keys, credentials, and runtime configuration are not included in this repository.
