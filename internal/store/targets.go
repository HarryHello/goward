package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
)

const targetCols = `id, name, protocol, ip, port, note, enabled, created_at, updated_at, host, owner_user_id`

func scanTarget(sc scanner) (Target, error) {
	var (
		t               Target
		enabled         int
		created, update int64
	)
	if err := sc.Scan(&t.ID, &t.Name, &t.Protocol, &t.IP, &t.Port, &t.Note, &enabled, &created, &update, &t.Host, &t.OwnerID); err != nil {
		return Target{}, err
	}
	t.Enabled = enabled != 0
	t.CreatedAt = unix(created)
	t.UpdatedAt = unix(update)
	return t, nil
}

func getTarget(ctx context.Context, tx *sql.Tx, id int64) (Target, error) {
	row := tx.QueryRowContext(ctx, `SELECT `+targetCols+` FROM targets WHERE id = ?`, id)
	t, err := scanTarget(row)
	if err != nil {
		return Target{}, wrapNotFound(err, fmt.Sprintf("target %d", id))
	}
	return t, nil
}

func hasGrant(ctx context.Context, tx *sql.Tx, userID, targetID int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM target_grants WHERE user_id = ? AND target_id = ?`, userID, targetID).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// validateTargetIP rejects anything that is not a literal public address.
// Targets are fixed at approval time and are never resolved at runtime, so a
// hostname is refused here as well.
func (s *Store) validateTargetIP(ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("%w: target address %q must be a literal IP", ErrValidation, ip)
	}
	if s.cfg.AllowPrivateTargets {
		return nil
	}
	switch {
	case parsed.IsUnspecified():
		return fmt.Errorf("%w: target address %s is unspecified", ErrValidation, ip)
	case parsed.IsLoopback():
		return fmt.Errorf("%w: target address %s is loopback", ErrValidation, ip)
	case parsed.IsPrivate():
		return fmt.Errorf("%w: target address %s is private", ErrValidation, ip)
	case parsed.IsLinkLocalUnicast(), parsed.IsLinkLocalMulticast():
		return fmt.Errorf("%w: target address %s is link-local", ErrValidation, ip)
	}
	for _, self := range s.cfg.SelfIPs {
		if self == ip {
			return fmt.Errorf("%w: target address %s belongs to this host", ErrValidation, ip)
		}
	}
	return nil
}

// CreateTarget approves a new forwarding destination. Administrators only.
func (s *Store) CreateTarget(ctx context.Context, actor Actor, nt NewTarget) (Target, error) {
	name := strings.TrimSpace(nt.Name)
	if name == "" || len(name) > 64 {
		return Target{}, fmt.Errorf("%w: target name must be 1-64 characters", ErrValidation)
	}
	if nt.Protocol != "tcp" && nt.Protocol != "udp" {
		return Target{}, fmt.Errorf("%w: protocol must be tcp or udp", ErrValidation)
	}
	if nt.Port < 1 || nt.Port > 65535 {
		return Target{}, fmt.Errorf("%w: target port must be 1-65535", ErrValidation)
	}
	if err := s.validateTargetIP(nt.IP); err != nil {
		return Target{}, err
	}
	if len(nt.Note) > 255 {
		return Target{}, fmt.Errorf("%w: note must be at most 255 characters", ErrValidation)
	}

	var out Target
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		now := s.nowUnix()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO targets (name, protocol, ip, port, note, enabled, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, 1, ?, ?)`,
			name, nt.Protocol, nt.IP, nt.Port, nt.Note, now, now)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		out, err = getTarget(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "target.create", TargetID: id, Result: "ok",
			SnapshotName: name, SnapshotProtocol: nt.Protocol, SnapshotPort: nt.Port,
			Detail: nt.IP,
		})
	})
	if err != nil {
		return Target{}, err
	}
	return out, nil
}

// SetTargetEnabled enables or disables a target. Disabling pauses every rule
// that points at it, in the same transaction.
func (s *Store) SetTargetEnabled(ctx context.Context, actor Actor, targetID int64, enabled bool) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		t, err := getTarget(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if t.Enabled == enabled {
			return fmt.Errorf("%w: target is already %s", ErrConflict, stateWord(enabled))
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx, `UPDATE targets SET enabled = ?, updated_at = ? WHERE id = ?`,
			boolToInt(enabled), now, targetID); err != nil {
			return err
		}
		action := "target.enable"
		if !enabled {
			action = "target.disable"
			if _, err := s.cascadePause(ctx, tx, actor, "target.disable", `r.target_id = ?`, []any{targetID}); err != nil {
				return err
			}
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: action, TargetID: targetID, Result: "ok",
			SnapshotName: t.Name, SnapshotProtocol: t.Protocol, SnapshotPort: t.Port,
		})
	})
}

// GrantTarget authorises one account to use one target.
func (s *Store) GrantTarget(ctx context.Context, actor Actor, userID, targetID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if _, err := getUser(ctx, tx, userID); err != nil {
			return err
		}
		t, err := getTarget(ctx, tx, targetID)
		if err != nil {
			return err
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO target_grants (user_id, target_id, created_at) VALUES (?, ?, ?)`,
			userID, targetID, now); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "grant.create", TargetID: targetID, Result: "ok",
			SnapshotName: t.Name, SnapshotProtocol: t.Protocol, SnapshotPort: t.Port,
			Detail: fmt.Sprintf("user_id=%d", userID),
		})
	})
}

// RevokeTarget removes one account's authorisation for one target and, in the
// same transaction, queues that account's affected rules for shutdown.
func (s *Store) RevokeTarget(ctx context.Context, actor Actor, userID, targetID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		t, err := getTarget(ctx, tx, targetID)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM target_grants WHERE user_id = ? AND target_id = ?`, userID, targetID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: grant does not exist", ErrNotFound)
		}
		if _, err := s.cascadePause(ctx, tx, actor, "grant.revoke",
			`r.user_id = ? AND r.target_id = ?`, []any{userID, targetID}); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "grant.revoke", TargetID: targetID, Result: "ok",
			SnapshotName: t.Name, SnapshotProtocol: t.Protocol, SnapshotPort: t.Port,
			Detail: fmt.Sprintf("user=%s", u.Username),
		})
	})
}

// ListTargets returns every target. Administrators only.
func (s *Store) ListTargets(ctx context.Context, actor Actor) ([]Target, error) {
	var out []Target
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+targetCols+` FROM targets ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanTarget(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListTargetsForUser returns the enabled targets an account may choose from.
func (s *Store) ListTargetsForUser(ctx context.Context, actor Actor, userID int64) ([]Target, error) {
	var out []Target
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT `+prefixCols("t", targetCols)+`
			FROM targets t
			JOIN target_grants g ON g.target_id = t.id
			WHERE g.user_id = ? AND t.enabled = 1
			ORDER BY t.id`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanTarget(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// prefixCols qualifies a column list with a table alias.
func prefixCols(alias, cols string) string {
	parts := strings.Split(cols, ", ")
	for i, p := range parts {
		parts[i] = alias + "." + p
	}
	return strings.Join(parts, ", ")
}
