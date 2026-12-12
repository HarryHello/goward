package store

import (
	"context"
	"database/sql"
	"fmt"
)

type PortRange struct {
	Min int
	Max int
}

func (r PortRange) valid() bool {
	return r.Min > 0 && r.Max >= r.Min && r.Max <= 65535
}

func readPortRange(ctx context.Context, tx *sql.Tx) (PortRange, error) {
	var r PortRange
	err := tx.QueryRowContext(ctx, `SELECT port_min, port_max FROM settings WHERE id = 1`).Scan(&r.Min, &r.Max)
	return r, err
}

// PortRange returns the range for new channels. Existing channels can hold
// ports outside this range after an administrator changes it.
func (s *Store) PortRange(ctx context.Context, actor Actor) (PortRange, error) {
	var r PortRange
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var err error
		r, err = readPortRange(ctx, tx)
		return err
	})
	return r, err
}

func (s *Store) SetPortRange(ctx context.Context, actor Actor, r PortRange) error {
	if !r.valid() {
		return fmt.Errorf("%w: invalid port range %d-%d", ErrValidation, r.Min, r.Max)
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE settings SET port_min = ?, port_max = ? WHERE id = 1`, r.Min, r.Max); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			ActorID: actor.UserID, ActorName: actor.Name,
			Action: "settings.ports", Result: "ok", Detail: fmt.Sprintf("%d-%d", r.Min, r.Max),
		})
	})
}
