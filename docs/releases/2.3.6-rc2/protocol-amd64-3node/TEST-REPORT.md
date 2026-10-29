# HoneyMesh 2.3.6-rc2: three-node AMD64 protocol test

Test date: 2026-10-29 UTC. AWS account `740185440674`, Region `us-east-1`. Result: **PASS** for the five tested traffic cases on each of three nodes.

## What changed

The `trust.go` update moves `getOrCreateTrust` outside a section holding `trustMu`, removing the deadlock that stalled signed ban processing in 2.3.6-rc1. `internal/license/verify.go` now verifies against both the original release public key and the HM-Keygen public key. HM-Keygen now signs HoneyMesh's current `cluster_id|expires_at|max_nodes|TIER` payload and emits the flat JSON schema. No private key was packaged or uploaded. The new package had no test-only public-key overlay.

## Environment and artifacts

Three disposable `t3.small` Amazon Linux 2023 instances reported `x86_64`: [instance proof](evidence/ec2-instances.json). The [CloudFormation stack](evidence/stack-before-cleanup.json) gave them a private encrypted artifact bucket, an instance role, no inbound SSH, and mesh TCP 9000 between peers. Each node generated its own TLS certificate; the public CA certificates formed a common trust bundle. All three installed the same rc2 AMD64 tarball (SHA-256 `bd2937beabd212bfd59422bffcf985337da681f632d51dece1f68bf6efb51e72`) and reported the same installed binary hash (`04e28867f2be785c3a64ead1b6d6c072a25855fc7c0bfee21b1884855844a3ca`): [A](evidence/prepare-a.json), [B](evidence/prepare-b.json), [C](evidence/prepare-c.json).

The updated HM-Keygen signed a short-lived, three-node Pro license with its existing local private key. The installed release binary accepted it on all three nodes; each service reported `license_tier=pro`, `premium_enabled=True`, `trusted_mesh_network_enabled=True`, an attached XDP program, and a process running as UID 993: [A](evidence/start-a.json), [B](evidence/start-b.json), [C](evidence/start-c.json). The private signing key remained on the workstation. The signed temporary license was removed after the test.

## Protocol and port results

Each node had a private `hmhost`/`hmclient` virtual Ethernet pair. A test server listened on `10.77.0.1` for TCP 80 and 8448 and UDP 53 and 9999; the host kernel answered ICMP echo. An isolated network namespace sent traffic from `10.77.0.4`. The [server](probe-server.py), [client](probe-client.py), [state checker](state-check.py), and [stack](stack.yaml) are retained for repeatability.

| Stage | Node A | Node B | Node C |
| --- | --- | --- | --- |
| Before ban, `10.77.0.4` | [All five replied](evidence/baseline-a.json) | [All five replied](evidence/baseline-b.json) | [All five replied](evidence/baseline-c.json) |
| Ban source | [MANUAL on A](evidence/post-a.json) | [REMOTE_MESH on B](evidence/post-b.json) | [REMOTE_MESH on C](evidence/post-c.json) |
| After ban, `10.77.0.4` | No reply on all five | No reply on all five | No reply on all five |
| Unbanned control, `10.77.0.5` | [All five replied](evidence/control-a.json) | [All five replied](evidence/control-b.json) | [All five replied](evidence/control-c.json) |

The initial ban injection returned HTTP 200 ([record](evidence/inject-a.json)). B and C each reported three online mesh entries, a `REMOTE_MESH` category, and mesh intelligence received in the final post-ban command. The five traffic cases were TCP 80, TCP 8448, UDP 53, UDP 9999, and ICMP echo. Each `no_reply` result is a 1.5-second socket timeout; the unbanned control demonstrates that the listeners remained reachable.

One preliminary post-ban command reported failure because the first client script classified `socket.timeout` as an error even though all packets were blocked ([A](evidence/initial-post-a.json), [B](evidence/initial-post-b.json), [C](evidence/initial-post-c.json)). After fixing that test script, the original one-minute test-mode ban expired. A fresh ban was issued ([record](evidence/fresh-inject-a.json)) and the corrected checks passed on all nodes. This was a probe-script and test-timing issue; the saved outputs show the distinction.

Local verification passed the keygen and HoneyMesh race test suites, the signed-license compatibility test including a tamper rejection, and `go vet` for both modules: [command exit codes](evidence/local-test-status.json). Package and source hashes are in the parent [SHA256SUMS](../SHA256SUMS).

## Limits and cleanup

This covers one source IP, one A-to-B/C ban propagation, IPv4 TCP and UDP on the listed ports, and ICMP echo on AMD64. It does not prove IPv6 behavior, every port, long-term reconnects, simultaneous conflicting bans, or Arm64. The [cleanup record](evidence/cleanup.json) confirms that the three instances were terminated and the stack and bucket were removed.
