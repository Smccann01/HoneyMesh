package enforcementengine

import (
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"honeymesh/internal/banownership"
)

// Kernel callbacks must be idempotent and verify that a requested map update
// succeeded. The engine persists desired grants before touching the kernel.
type Kernel interface {
	Apply(ip string) error
	Remove(ip string) error
}

type Grant struct {
	IP        string
	Owner     banownership.Owner
	ExpiresAt time.Time
	Reason    string
}

type Engine struct {
	db     *sql.DB
	kernel Kernel
	mu     sync.Mutex
}

const maxActiveGrantsPerIP = 128

func kindLimit(kind banownership.Kind) int {
	switch kind {
	case banownership.Local:
		return 16
	case banownership.App:
		return 32
	case banownership.Mesh:
		return 16
	case banownership.Exchange:
		return 64
	default:
		return 0
	}
}

func New(db *sql.DB, kernel Kernel) (*Engine, error) {
	if db == nil || kernel == nil {
		return nil, errors.New("enforcement engine requires storage and kernel")
	}
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS enforcement_grants (
		ip TEXT NOT NULL,
		owner_kind TEXT NOT NULL,
		owner_id TEXT NOT NULL,
		expires_at_ns INTEGER NOT NULL,
		reason TEXT NOT NULL,
		PRIMARY KEY (ip, owner_kind, owner_id)
	);
	CREATE INDEX IF NOT EXISTS idx_enforcement_grants_expiry ON enforcement_grants(expires_at_ns);
	CREATE TABLE IF NOT EXISTS enforcement_ip_state (
		ip TEXT PRIMARY KEY,
		kernel_applied INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT ''
	);`)
	if err != nil {
		return nil, err
	}
	return &Engine{db: db, kernel: kernel}, nil
}

func canonicalIP(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		return "", errors.New("invalid source IP")
	}
	return ip.Unmap().String(), nil
}

func validOwner(owner banownership.Owner) bool {
	if len(owner.ID) == 0 || len(owner.ID) > 128 {
		return false
	}
	switch owner.Kind {
	case banownership.Local, banownership.App, banownership.Mesh, banownership.Exchange:
		return true
	default:
		return false
	}
}

// Put persists one justification and reconciles the effective kernel rule.
// A failed kernel operation leaves the desired grant in storage for retry.
func (e *Engine) Put(grant Grant, now time.Time) (banownership.Decision, error) {
	ip, err := canonicalIP(grant.IP)
	if err != nil || !validOwner(grant.Owner) || !grant.ExpiresAt.After(now) || grant.ExpiresAt.Sub(now) > 24*time.Hour || len(grant.Reason) > 300 {
		return banownership.Decision{}, errors.New("invalid enforcement grant")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	tx, err := e.db.Begin()
	if err != nil {
		return banownership.Decision{}, err
	}
	defer tx.Rollback()
	var activeOthers int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM enforcement_grants WHERE ip=? AND expires_at_ns>? AND NOT (owner_kind=? AND owner_id=?)`,
		ip, now.UnixNano(), grant.Owner.Kind, grant.Owner.ID).Scan(&activeOthers); err != nil {
		return banownership.Decision{}, err
	}
	if activeOthers >= maxActiveGrantsPerIP {
		return banownership.Decision{}, errors.New("active enforcement grant limit reached for source IP")
	}
	var sameKindOthers int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM enforcement_grants WHERE ip=? AND owner_kind=? AND expires_at_ns>? AND owner_id<>?`,
		ip, grant.Owner.Kind, now.UnixNano(), grant.Owner.ID).Scan(&sameKindOthers); err != nil {
		return banownership.Decision{}, err
	}
	if sameKindOthers >= kindLimit(grant.Owner.Kind) {
		return banownership.Decision{}, errors.New("active enforcement grant limit reached for owner kind")
	}
	_, err = tx.Exec(`INSERT INTO enforcement_grants (ip,owner_kind,owner_id,expires_at_ns,reason)
		VALUES (?,?,?,?,?) ON CONFLICT(ip,owner_kind,owner_id)
		DO UPDATE SET expires_at_ns=excluded.expires_at_ns, reason=excluded.reason`,
		ip, grant.Owner.Kind, grant.Owner.ID, grant.ExpiresAt.UnixNano(), grant.Reason)
	if err != nil {
		return banownership.Decision{}, err
	}
	if _, err = tx.Exec(`INSERT OR IGNORE INTO enforcement_ip_state (ip) VALUES (?)`, ip); err != nil {
		return banownership.Decision{}, err
	}
	if err = tx.Commit(); err != nil {
		return banownership.Decision{}, err
	}
	return e.reconcileLocked(ip, now)
}

// Remove drops exactly one justification. Other grants still justify the rule.
func (e *Engine) Remove(ipRaw string, owner banownership.Owner, now time.Time) (banownership.Decision, error) {
	ip, err := canonicalIP(ipRaw)
	if err != nil || !validOwner(owner) {
		return banownership.Decision{}, errors.New("invalid enforcement owner")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.db.Exec(`DELETE FROM enforcement_grants WHERE ip=? AND owner_kind=? AND owner_id=?`, ip, owner.Kind, owner.ID); err != nil {
		return banownership.Decision{}, err
	}
	if _, err := e.db.Exec(`INSERT OR IGNORE INTO enforcement_ip_state (ip) VALUES (?)`, ip); err != nil {
		return banownership.Decision{}, err
	}
	return e.reconcileLocked(ip, now)
}

// ReconcileAll is required after the BPF objects are loaded at startup. It
// also retries operations that failed after desired state was persisted.
func (e *Engine) ReconcileAll(now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, err := e.db.Query(`SELECT ip FROM enforcement_ip_state ORDER BY ip`)
	if err != nil {
		return err
	}
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return err
		}
		ips = append(ips, ip)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var failures []error
	for _, ip := range ips {
		if _, err := e.reconcileLocked(ip, now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", ip, err))
		}
	}
	return errors.Join(failures...)
}

// Sweep removes expired grants, then reconciles every affected address.
func (e *Engine) Sweep(now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, err := e.db.Query(`SELECT DISTINCT ip FROM enforcement_grants WHERE expires_at_ns<=?`, now.UnixNano())
	if err != nil {
		return err
	}
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return err
		}
		ips = append(ips, ip)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if _, err := e.db.Exec(`DELETE FROM enforcement_grants WHERE expires_at_ns<=?`, now.UnixNano()); err != nil {
		return err
	}
	var failures []error
	for _, ip := range ips {
		if _, err := e.reconcileLocked(ip, now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", ip, err))
		}
	}
	return errors.Join(failures...)
}

// Grants returns the active, independently attributable reasons for an IP.
func (e *Engine) Grants(raw string, now time.Time) ([]Grant, error) {
	ip, err := canonicalIP(raw)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, err := e.db.Query(`SELECT owner_kind,owner_id,expires_at_ns,reason FROM enforcement_grants WHERE ip=? AND expires_at_ns>?`, ip, now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []Grant
	for rows.Next() {
		var kind, id, reason string
		var exp int64
		if err := rows.Scan(&kind, &id, &exp, &reason); err != nil {
			return nil, err
		}
		grants = append(grants, Grant{IP: ip, Owner: banownership.Owner{Kind: banownership.Kind(kind), ID: id}, ExpiresAt: time.Unix(0, exp), Reason: reason})
	}
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Owner.Kind != grants[j].Owner.Kind {
			return grants[i].Owner.Kind < grants[j].Owner.Kind
		}
		return grants[i].Owner.ID < grants[j].Owner.ID
	})
	return grants, rows.Err()
}

func (e *Engine) reconcileLocked(ip string, now time.Time) (banownership.Decision, error) {
	rows, err := e.db.Query(`SELECT owner_kind,owner_id,expires_at_ns FROM enforcement_grants WHERE ip=? AND expires_at_ns>?`, ip, now.UnixNano())
	if err != nil {
		return banownership.Decision{}, err
	}
	ledger := banownership.New()
	for rows.Next() {
		var kind, id string
		var exp int64
		if err := rows.Scan(&kind, &id, &exp); err != nil {
			rows.Close()
			return banownership.Decision{}, err
		}
		if _, err := ledger.Put(ip, banownership.Owner{Kind: banownership.Kind(kind), ID: id}, time.Unix(0, exp), now); err != nil {
			rows.Close()
			return banownership.Decision{}, err
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return banownership.Decision{}, err
	}
	decision, err := ledger.Decision(ip, now)
	if err != nil {
		return decision, err
	}
	if decision.Active {
		err = e.kernel.Apply(ip)
	} else {
		err = e.kernel.Remove(ip)
	}
	if err != nil {
		_, _ = e.db.Exec(`UPDATE enforcement_ip_state SET last_error=? WHERE ip=?`, err.Error(), ip)
		return decision, err
	}
	if decision.Active {
		_, err = e.db.Exec(`UPDATE enforcement_ip_state SET kernel_applied=1,last_error='' WHERE ip=?`, ip)
	} else {
		_, err = e.db.Exec(`DELETE FROM enforcement_ip_state WHERE ip=?`, ip)
	}
	return decision, err
}
