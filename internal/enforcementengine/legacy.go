package enforcementengine

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"honeymesh/internal/banownership"
)

const legacyMigrationName = "legacy-bans-v1"

// ImportLegacyBans is a one-time cutover operation. It copies exactly the
// unexpired legacy bans at the point all legacy writers are stopped. It does
// not touch the kernel; ReconcileAll must follow after the new writer starts.
// Do not call this while old ban/release handlers can still mutate `bans`.
func (e *Engine) ImportLegacyBans(now time.Time) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tx, err := e.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var marker string
	err = tx.QueryRow(`SELECT name FROM enforcement_migrations WHERE name=?`, legacyMigrationName).Scan(&marker)
	if err == nil {
		return 0, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	rows, err := tx.Query(`SELECT ip,expires FROM bans`)
	if err != nil {
		return 0, fmt.Errorf("read legacy bans: %w", err)
	}
	type legacyBan struct {
		ip      string
		expires time.Time
	}
	var pending []legacyBan
	for rows.Next() {
		var raw string
		var seconds int64
		if err := rows.Scan(&raw, &seconds); err != nil {
			rows.Close()
			return 0, err
		}
		if seconds <= now.Unix() {
			continue
		}
		ip, err := canonicalIP(raw)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("invalid legacy ban address: %w", err)
		}
		expires := time.Unix(seconds, 0)
		pending = append(pending, legacyBan{ip: ip, expires: expires})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, ban := range pending {
		owner := banownership.Owner{Kind: banownership.Local, ID: "legacy:" + ban.ip}
		if !validOwner(owner) {
			return 0, errors.New("legacy owner ID exceeds limit")
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO enforcement_grants
			(ip,owner_kind,owner_id,expires_at_ns,reason,policy_version,evidence_refs_json)
			VALUES (?,?,?,?,?,'rc4-legacy-import-v1','[]')`, ban.ip, owner.Kind, owner.ID, ban.expires.UnixNano(), "legacy_ban"); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO enforcement_ip_state (ip) VALUES (?)`, ban.ip); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO enforcement_migrations (name,completed_at_ns) VALUES (?,?)`, legacyMigrationName, now.UnixNano()); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(pending), nil
}
