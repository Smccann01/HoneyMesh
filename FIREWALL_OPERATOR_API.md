# Firewall operator grant API candidate

This source candidate adds an authenticated, versioned API for the local Network Decode firewall console. It is not in the installed or previously signed RC4 Core artifact. Do not enable the console's host-write flag on customer hosts based on these component tests.

## Contract

`GET /api/enforcement/contract` returns `contract_version: 1`, agent version, mode, UEE readiness, XDP attachment, and support for operator grants and scoped release. The console refuses scoped writes unless this contract is present and valid. Protected reads use the existing endpoints.

`POST /api/enforcement/operator-grants` accepts a JSON exact source IP, `ttl_seconds` from 30 through 300, and an optional short reason. It rejects protected sources and TEST mode. Core generates a random `firewall-console:<32 lowercase hex>` owner ID, stores an independent local UEE grant, and returns that ID and expiry. HTTP 200 means reconciliation succeeded; HTTP 202 means the desired grant was stored but kernel/view reconciliation is pending. A 202 response must never be described as an active block.

`POST /api/enforcement/operator-grants/release` accepts the exact IP and generated grant ID. It removes only that owner. It does not use `/api/ban/release` or set an allow override. HTTP 200 means reconciliation succeeded; HTTP 202 means the grant was removed but kernel/view reconciliation is pending. The API never accepts a local detection, app, mesh, or Exchange owner ID as an operator grant.

All routes require `X-Honey-Token` authentication. Mutations also enforce the existing dashboard Origin rule and bounded JSON bodies. The UEE remains the only XDP map writer and records its usual decision audit. The caller must inspect `/api/enforcement/grants` to confirm effective and kernel-applied state.

## Qualification remaining

Build and publisher-sign the exact Core candidate, deploy on disposable IPv4/IPv6 VMs, test selected and control packet traffic, four-owner overlap, grant expiry, scoped release, TEST rollback, reboot, kernel failure, and management recovery. Delete the VMs after evidence collection. The prior signed `auto-ttl-core` artifact does not implement this API.
