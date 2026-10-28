package main

import "time"

// ─────────────────────────────────────────────
// BAN DURATION POLICY
// ─────────────────────────────────────────────

func getBanDuration() time.Duration {
	switch Mode() {
	case ModeTest:
		return 1 * time.Minute
	case ModeEnforce:
		return 5 * time.Hour
	case ModeLockdown:
		return 24 * time.Hour
	default:
		return 5 * time.Minute
	}
}

func getWatchdogDuration() time.Duration {
	switch Mode() {
	case ModeTest:
		return 1 * time.Minute
	case ModeEnforce:
		return 1 * time.Hour
	case ModeLockdown:
		return 24 * time.Hour
	default:
		return 30 * time.Minute
	}
}

// ─────────────────────────────────────────────
// ENFORCEMENT GATE
// ─────────────────────────────────────────────

func shouldEnforce(ip string, severity int) bool {
	if Mode() == ModeTest {
		return false
	}
	if Mode() == ModeLockdown {
		return true
	}
	if Mode() == ModeEnforce {
		return severity >= 1
	}
	return false
}

// ─────────────────────────────────────────────
// POLICY-AWARE BAN WRAPPER
// ─────────────────────────────────────────────

func policyBan(
	ip, targetIP, target, service, category, reason string,
	entropy float64,
	severity int,
	iface string,
	duration time.Duration,
) {
	if isWhitelisted(ip) {
		return
	}

	// Count as a threat even if enforcement is disabled.
	localThreats.Add(1)

	if !shouldEnforce(ip, severity) {
		return
	}

	triggerBan(ip, targetIP, target, service, category, reason, entropy, severity, iface, duration)
}
