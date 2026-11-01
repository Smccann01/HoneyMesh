package enforcementengine

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"honeymesh/internal/banownership"
	_ "modernc.org/sqlite"
)

type fakeKernel struct {
	active     map[string]bool
	failApply  bool
	failRemove bool
}

func TestGrantLimitIsBoundedPerSource(t *testing.T) {
	e, kernel, _ := testEngine(t)
	now := time.Now()
	ip := "192.0.2.19"
	for i := 0; i < kindLimit(banownership.Exchange); i++ {
		owner := banownership.Owner{Kind: banownership.Exchange, ID: fmt.Sprintf("signal-%d", i)}
		if _, err := e.Put(Grant{IP: ip, Owner: owner, ExpiresAt: now.Add(time.Minute), Reason: "test", PolicyVersion: "rc4-test-1"}, now); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	if _, err := e.Put(Grant{IP: ip, Owner: banownership.Owner{Kind: banownership.Exchange, ID: "overflow"}, ExpiresAt: now.Add(time.Minute), Reason: "test", PolicyVersion: "rc4-test-1"}, now); err == nil {
		t.Fatal("65th active owner accepted")
	}
	if _, err := e.Put(Grant{IP: ip, Owner: banownership.Owner{Kind: banownership.Local, ID: "local-trap"}, ExpiresAt: now.Add(time.Minute), Reason: "direct detection", PolicyVersion: "rc4-test-1"}, now); err != nil {
		t.Fatalf("shared-signal limit blocked direct local protection: %v", err)
	}
	if _, err := e.Put(Grant{IP: ip, Owner: banownership.Owner{Kind: banownership.Exchange, ID: "signal-0"}, ExpiresAt: now.Add(2 * time.Minute), Reason: "updated", PolicyVersion: "rc4-test-1"}, now); err != nil {
		t.Fatalf("existing owner could not refresh at limit: %v", err)
	}
	grants, err := e.Grants(ip, now)
	if err != nil || len(grants) != kindLimit(banownership.Exchange)+1 || !kernel.active[ip] {
		t.Fatalf("grant limit affected active block: len=%d active=%v err=%v", len(grants), kernel.active[ip], err)
	}
}

func (k *fakeKernel) Apply(ip string) error {
	if k.failApply {
		return errors.New("apply failed")
	}
	k.active[ip] = true
	return nil
}

func (k *fakeKernel) Remove(ip string) error {
	if k.failRemove {
		return errors.New("remove failed")
	}
	delete(k.active, ip)
	return nil
}

func testEngine(t *testing.T) (*Engine, *fakeKernel, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	kernel := &fakeKernel{active: make(map[string]bool)}
	engine, err := New(db, kernel)
	if err != nil {
		t.Fatal(err)
	}
	return engine, kernel, db
}

func TestIndependentGrantsPreserveKernelUntilFinalOwner(t *testing.T) {
	e, kernel, _ := testEngine(t)
	now := time.Now()
	ip := "192.0.2.8"
	owners := []banownership.Owner{
		{Kind: banownership.Local, ID: "trap-80"},
		{Kind: banownership.App, ID: "app-a:event-1"},
		{Kind: banownership.Exchange, ID: "signal-a"},
		{Kind: banownership.Exchange, ID: "signal-b"},
	}
	for i, owner := range owners {
		decision, err := e.Put(Grant{IP: ip, Owner: owner, ExpiresAt: now.Add(time.Duration(i+1) * time.Minute), Reason: "controlled test", PolicyVersion: "rc4-test-1"}, now)
		if err != nil || decision.Owners != i+1 || !kernel.active[ip] {
			t.Fatalf("grant %d: decision=%+v err=%v kernel=%v", i, decision, err, kernel.active)
		}
	}
	for i, owner := range owners {
		decision, err := e.Remove(ip, owner, now)
		if err != nil || decision.Owners != len(owners)-i-1 || kernel.active[ip] != (i < len(owners)-1) {
			t.Fatalf("remove %d: decision=%+v err=%v kernel=%v", i, decision, err, kernel.active)
		}
	}
}

func TestKernelFailureKeepsDesiredStateForRetry(t *testing.T) {
	e, kernel, db := testEngine(t)
	now := time.Now()
	owner := banownership.Owner{Kind: banownership.App, ID: "app-a:event-1"}
	kernel.failApply = true
	if _, err := e.Put(Grant{IP: "::ffff:192.0.2.8", Owner: owner, ExpiresAt: now.Add(time.Minute), Reason: "app evidence", PolicyVersion: "rc4-test-1"}, now); err == nil {
		t.Fatal("kernel failure hidden")
	}
	grants, err := e.Grants("192.0.2.8", now)
	if err != nil || len(grants) != 1 || grants[0].IP != "192.0.2.8" {
		t.Fatalf("desired grant lost: grants=%v err=%v", grants, err)
	}
	var kernelApplied int
	var lastError string
	if err := db.QueryRow(`SELECT kernel_applied,last_error FROM enforcement_ip_state WHERE ip=?`, "192.0.2.8").Scan(&kernelApplied, &lastError); err != nil || kernelApplied != 0 || lastError == "" {
		t.Fatalf("failed apply not recorded: applied=%d error=%q db=%v", kernelApplied, lastError, err)
	}
	var result, reconcileStatus, operation string
	if err := db.QueryRow(`SELECT result,reconcile_status,operation FROM enforcement_decision_audit ORDER BY id DESC LIMIT 1`).Scan(&result, &reconcileStatus, &operation); err != nil || result != "error" || reconcileStatus != "retry" || operation != "apply" {
		t.Fatalf("failed apply audit missing: %q %q %q err=%v", result, reconcileStatus, operation, err)
	}
	kernel.failApply = false
	restarted, err := New(db, kernel)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileAll(now); err != nil || !kernel.active["192.0.2.8"] {
		t.Fatalf("restart did not apply desired grant: %v active=%v", err, kernel.active)
	}
	kernel.failRemove = true
	if _, err := restarted.Remove("192.0.2.8", owner, now); err == nil {
		t.Fatal("failed removal acknowledged")
	}
	if !kernel.active["192.0.2.8"] {
		t.Fatal("fake kernel unexpectedly released")
	}
	if err := db.QueryRow(`SELECT kernel_applied,last_error FROM enforcement_ip_state WHERE ip=?`, "192.0.2.8").Scan(&kernelApplied, &lastError); err != nil || kernelApplied != 1 || lastError == "" {
		t.Fatalf("failed removal not recorded: applied=%d error=%q db=%v", kernelApplied, lastError, err)
	}
	if err := db.QueryRow(`SELECT result,reconcile_status,operation FROM enforcement_decision_audit ORDER BY id DESC LIMIT 1`).Scan(&result, &reconcileStatus, &operation); err != nil || result != "error" || reconcileStatus != "retry" || operation != "remove" {
		t.Fatalf("failed removal audit missing: %q %q %q err=%v", result, reconcileStatus, operation, err)
	}
	kernel.failRemove = false
	if err := restarted.ReconcileAll(now); err != nil || kernel.active["192.0.2.8"] {
		t.Fatalf("failed removal was not retried: %v active=%v", err, kernel.active)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM enforcement_ip_state WHERE ip=?`, "192.0.2.8").Scan(&count); err != nil || count != 0 {
		t.Fatalf("released state was not pruned: count=%d err=%v", count, err)
	}
}

func TestExpiryOnlyRemovesExpiredOwner(t *testing.T) {
	e, kernel, _ := testEngine(t)
	now := time.Now()
	ip := "2001:db8::8"
	short := banownership.Owner{Kind: banownership.Local, ID: "short"}
	long := banownership.Owner{Kind: banownership.Mesh, ID: "peer-b"}
	for _, grant := range []Grant{
		{IP: ip, Owner: short, ExpiresAt: now.Add(30 * time.Second), Reason: "short", PolicyVersion: "rc4-test-1"},
		{IP: ip, Owner: long, ExpiresAt: now.Add(2 * time.Minute), Reason: "long", PolicyVersion: "rc4-test-1"},
	} {
		if _, err := e.Put(grant, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Sweep(now.Add(time.Minute)); err != nil || !kernel.active[ip] {
		t.Fatalf("sweep removed surviving owner: %v active=%v", err, kernel.active)
	}
	grants, err := e.Grants(ip, now.Add(time.Minute))
	if err != nil || len(grants) != 1 || grants[0].Owner != long {
		t.Fatalf("wrong remaining grants: %v %v", grants, err)
	}
	if err := e.Sweep(now.Add(3 * time.Minute)); err != nil || kernel.active[ip] {
		t.Fatalf("final expiry failed: %v active=%v", err, kernel.active)
	}
}
