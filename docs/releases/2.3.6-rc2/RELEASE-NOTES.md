# HoneyMesh 2.3.6-rc2 Iron Hive

This release candidate fixes the federation trust-lock deadlock found in the three-node 2.3.6-rc1 test. It also accepts licenses signed by the updated HM-Keygen key while retaining the original release public key, so existing licenses remain verifiable.

The updated generator creates the current flat license format and checks that its existing private and public keys match. It creates a mode `0600` output file and refuses to overwrite an existing license. The generator source archive contains no signing key.

The AMD64 tar, Debian, and RPM packages were built from this source. The published-binary path was exercised on three `x86_64` EC2 nodes with a license from the updated generator. See [the protocol test report](protocol-amd64-3node/TEST-REPORT.md) and [checksums](SHA256SUMS). Arm64 was not rebuilt or tested for rc2.
