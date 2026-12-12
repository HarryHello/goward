package store

import (
	"context"
	"database/sql"
)

// insertAudit appends one audit row. It must be called inside the same
// transaction as the change it records.
func (s *Store) insertAudit(ctx context.Context, tx *sql.Tx, ev AuditEvent) error {
	at := ev.At
	if at.IsZero() {
		at = s.nowTime()
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO audit_events
		   (at, actor_id, actor_name, action, rule_id, target_id, result, snapshot_name, snapshot_protocol, snapshot_port, detail)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		at.Unix(), ev.ActorID, ev.ActorName, ev.Action, ev.RuleID, ev.TargetID, ev.Result,
		ev.SnapshotName, ev.SnapshotProtocol, ev.SnapshotPort, ev.Detail)
	return err
}

// ListAudit returns the most recent audit rows, newest first. Administrators
// only.
func (s *Store) ListAudit(ctx context.Context, actor Actor, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []AuditEvent
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT id, at, actor_id, actor_name, action, rule_id, target_id, result,
			       snapshot_name, snapshot_protocol, snapshot_port, detail
			FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				ev AuditEvent
				at int64
			)
			if err := rows.Scan(&ev.ID, &at, &ev.ActorID, &ev.ActorName, &ev.Action,
				&ev.RuleID, &ev.TargetID, &ev.Result, &ev.SnapshotName,
				&ev.SnapshotProtocol, &ev.SnapshotPort, &ev.Detail); err != nil {
				return err
			}
			ev.At = unix(at)
			out = append(out, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
