# HoneyMesh 2.3.6-rc1

This candidate moves packaged HoneyMesh to a persistent systemwide `systemd` service running as the dedicated `honeymesh` user. Runtime data and generated credentials live under `/var/lib/honeymesh`; the operator config and TLS keys remain root-owned. The installer backs up existing config and state before changing ownership. Interface selections made through the dashboard or TUI survive restart, and edits to the operator config refresh interface, trap, and security selections. The tar installer stops an active HoneyMesh service before replacing its executable and starts it again afterward.

**Compatibility:** Linux kernel 5.8 or newer is required for the bounded BPF capability model. A prior `drop_privileges=true` setting is obsolete under the service account model. On a systemd host, installation enables and starts the service unless a manually running HoneyMesh process is detected. See `MANUAL.md` in the source archive for handover and rollback steps.

Six packages and the source archive are listed in `SHA256SUMS`. The test evidence and remaining test limits are in `TEST-AND-SECURITY-REPORT.md`.
