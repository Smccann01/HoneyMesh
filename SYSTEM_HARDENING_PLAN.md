# Autonomous System Hardening Application Plan

## 1) Mission and Operating Constraints

Build an autonomous service that continuously detects system drift, classifies intent (benign vs suspicious), and executes policy-driven remediation while protecting its own runtime and data.

**Primary goals**
- Detect unauthorized changes quickly.
- Contain and remediate with minimal downtime.
- Preserve forensic evidence.
- Resist tampering and forced disablement.

**Non-goals (v1)**
- Perfect prevention of all root-level attacks.
- Fully autonomous policy generation without operator approval.

## 2) Scope and Deployment Target

**Initial target**: Linux servers (systemd-based, x86_64 and ARM64).

**Deferred target**: Kubernetes/container runtime enforcement (post-v1).

Rationale: host-level hardening is simpler for first productionization and provides reusable primitives for later container integration.

## 3) Architecture: Closed-Loop OODA Security Engine

1. **Observe**
   - File integrity events (inotify/fanotify in v1, eBPF in v2).
   - Process creation and privilege transitions.
   - Network socket creation and sensitive outbound connections.
   - Kernel module load/unload events.
2. **Orient**
   - Compare events and periodic snapshots against signed baseline.
   - Enrich with context (actor UID, parent PID, package manager activity window, change ticket correlation).
3. **Decide**
   - Policy engine (OPA/Rego) computes `allow`, `alert`, `quarantine`, `rollback`.
   - Confidence score and safety guardrails (never auto-remediate if risk of service outage exceeds threshold).
4. **Act**
   - Isolate process, revoke temporary credentials, restore files from sealed backup, restart known-safe service units.
   - Emit immutable audit event and pager notification.

## 4) Core Components

- **Sensor Agent (least privilege)**
  - Collects events and signed periodic snapshots.
- **Policy Engine**
  - Evaluates rules and exceptions.
- **Remediation Controller**
  - Executes idempotent action bundles with rollback support.
- **Evidence Store**
  - Append-only logs, tamper-evident hashing (hash chain or Merkle batching).
- **Baseline/State Store**
  - Signed metadata + encrypted payloads.
- **Control Plane API**
  - Policy updates, approvals, break-glass workflows.

## 5) Self-Protection Design

1. **Mutual watchdog model**
   - `guardiand` monitors `sensord`; `sensord` heartbeat-checks `guardiand`.
2. **Startup trust chain**
   - Signed binaries and policy bundles validated at boot.
3. **Config immutability controls**
   - Read-only mounts + signature verification before reload.
4. **Anti-tamper eventing**
   - Alert on ptrace attach attempts, suspicious signals, binary replacement.
5. **Fail-secure modes**
   - If policy or key material is invalid, enter monitor-only or isolate mode per environment profile.

## 6) Data Protection Model

- Envelope encryption for baseline and secrets.
- Hardware-backed keys where available (TPM/HSM/KMS).
- Key rotation every N days plus on compromise indicators.
- Optional environment binding (host identity checks).
- Secure wipe/zeroization routines for in-memory sensitive blobs.

## 7) Policy Model and Decision Safety

Define four response tiers:
- **Tier 0**: observe only.
- **Tier 1**: alert + evidence capture.
- **Tier 2**: containment (process/network quarantine).
- **Tier 3**: rollback/recover.

Guardrails:
- Require dual condition for destructive remediation (`high confidence` AND `approved policy class`).
- Built-in denylist of files/services never auto-modified in production without explicit flag.
- Dead-man switch to disable autonomous actions if repeated remediation loops detected.

## 8) Delivery Roadmap

### Phase 0 (Week 0-1): Threat Model and Design
- STRIDE + abuse-case workshop.
- Asset inventory and blast-radius classification.
- Success criteria and SLO definitions.

### Phase 1 (Week 2-4): Baseline and Telemetry MVP
- Snapshot critical paths (`/etc`, `/usr/bin`, service configs).
- Event collection and normalized schema.
- Signed baseline generation and verification.

### Phase 2 (Week 5-7): Drift Detection + Policy Engine
- Integrate OPA/Rego policy evaluation.
- Support maintenance windows and approved change tickets.
- Alert routing to SIEM/on-call.

### Phase 3 (Week 8-10): Automated Remediation
- Idempotent playbooks for top 10 high-confidence incidents.
- Transactional rollback primitives and post-action verification.

### Phase 4 (Week 11-13): Self-Defense Hardening
- Mutual watchdog, anti-tamper hooks, binary/policy signature checks.
- Chaos/security testing for kill attempts and persistence attacks.

### Phase 5 (Week 14-16): Pilot and Production Readiness
- Canary rollout (5% -> 25% -> 100%).
- Runbooks, metrics dashboard, executive risk reporting.

## 9) Metrics and Exit Criteria

**Detection quality**
- Mean time to detect (MTTD).
- False positive rate by policy family.

**Response quality**
- Mean time to contain (MTTC).
- Auto-remediation success rate.
- Service-impact rate from remediation actions.

**Resilience**
- Successful self-recovery from daemon kill attempts.
- Integrity-check pass rate after upgrade/restart.

## 10) Recommended v1 Tech Stack

- **Language**: Rust (agent/controller), Go acceptable alternative.
- **Policy**: Open Policy Agent + Rego bundles.
- **Eventing**: inotify/fanotify initially; eBPF expansion for syscall depth.
- **Storage**: SQLite/SQLCipher local + remote append-only log sink.
- **Crypto**: libsodium/ring + OS KMS integration.
- **Packaging**: systemd unit + signed release artifacts.

## 11) Immediate Next Steps

1. Decide deployment profile: `monitor-only` vs `autonomous remediation` for pilot.
2. Select top 10 assets to baseline and top 10 incident playbooks.
3. Draft first Rego policies:
   - unauthorized `sshd_config` mutation,
   - unknown privileged process start,
   - unexpected outbound connection to blocked CIDR.
4. Stand up test lab to replay benign and malicious change scenarios.

---

## Initial Assumptions to Validate

- Running with root-equivalent privileges is acceptable for sensor/remediator.
- Controlled egress exists for alerting and key management.
- Ops team can support a break-glass approval path.
