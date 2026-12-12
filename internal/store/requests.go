package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// RequestStatus is the state of a target request.
type RequestStatus string

const (
	RequestPending  RequestStatus = "pending"
	RequestApproved RequestStatus = "approved"
	RequestRejected RequestStatus = "rejected"
)

// TargetRequest is a friend's request for a destination that is not approved
// yet. A request is only stored: nothing is resolved, probed or connected.
type TargetRequest struct {
	ID         int64
	UserID     int64
	Username   string
	Name       string
	Protocol   string
	Host       string
	Port       int
	Note       string
	Status     RequestStatus
	CreatedAt  time.Time
	ResolvedAt time.Time
	ResolvedBy int64
}

// NewTargetRequest describes a request to store.
type NewTargetRequest struct {
	Name     string
	Protocol string
	// Host is whatever the friend wrote. It is deliberately not resolved
	// here: an administrator resolves and validates it at approval time.
	Host string
	Port int
	Note string
}

const requestCols = `r.id, r.user_id, u.username, r.name, r.protocol, r.host, r.port, r.note, r.status, r.created_at, r.resolved_at, r.resolved_by`

func scanRequest(sc scanner) (TargetRequest, error) {
	var (
		tr         TargetRequest
		status     string
		created    int64
		resolvedAt int64
	)
	if err := sc.Scan(&tr.ID, &tr.UserID, &tr.Username, &tr.Name, &tr.Protocol,
		&tr.Host, &tr.Port, &tr.Note, &status, &created, &resolvedAt, &tr.ResolvedBy); err != nil {
		return TargetRequest{}, err
	}
	tr.Status = RequestStatus(status)
	tr.CreatedAt = unix(created)
	if resolvedAt > 0 {
		tr.ResolvedAt = unix(resolvedAt)
	}
	return tr, nil
}

// CreateTargetRequest records a pending request. It never contacts the
// requested host.
func (s *Store) CreateTargetRequest(ctx context.Context, actor Actor, userID int64, nr NewTargetRequest) (TargetRequest, error) {
	name := strings.TrimSpace(nr.Name)
	if name == "" || len(name) > 64 {
		return TargetRequest{}, fmt.Errorf("%w: request name must be 1-64 characters", ErrValidation)
	}
	if nr.Protocol != "tcp" && nr.Protocol != "udp" {
		return TargetRequest{}, fmt.Errorf("%w: protocol must be tcp or udp", ErrValidation)
	}
	host := strings.TrimSpace(nr.Host)
	if host == "" || len(host) > 255 {
		return TargetRequest{}, fmt.Errorf("%w: host must be 1-255 characters", ErrValidation)
	}
	if nr.Port < 1 || nr.Port > 65535 {
		return TargetRequest{}, fmt.Errorf("%w: port must be 1-65535", ErrValidation)
	}
	if len(nr.Note) > 255 {
		return TargetRequest{}, fmt.Errorf("%w: note must be at most 255 characters", ErrValidation)
	}

	var out TargetRequest
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != 0 && actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !u.Enabled {
			return fmt.Errorf("%w: account is disabled", ErrForbidden)
		}
		now := s.nowUnix()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO target_requests (user_id, name, protocol, host, port, note, status, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`,
			userID, name, nr.Protocol, host, nr.Port, nr.Note, now)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		row := tx.QueryRowContext(ctx,
			`SELECT `+requestCols+` FROM target_requests r JOIN users u ON u.id = r.user_id WHERE r.id = ?`, id)
		out, err = scanRequest(row)
		if err != nil {
			return wrapNotFound(err, fmt.Sprintf("target request %d", id))
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "request.create", Result: "pending",
			SnapshotName: name, SnapshotProtocol: nr.Protocol, SnapshotPort: nr.Port,
			Detail: host,
		})
	})
	if err != nil {
		return TargetRequest{}, err
	}
	return out, nil
}

// ListTargetRequestsForUser returns one account's own requests, newest first.
func (s *Store) ListTargetRequestsForUser(ctx context.Context, actor Actor, userID int64) ([]TargetRequest, error) {
	var out []TargetRequest
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != 0 && actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT `+requestCols+` FROM target_requests r JOIN users u ON u.id = r.user_id
			 WHERE r.user_id = ? ORDER BY r.id DESC`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			tr, err := scanRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, tr)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListTargetRequests returns every request. Administrators only.
func (s *Store) ListTargetRequests(ctx context.Context, actor Actor) ([]TargetRequest, error) {
	var out []TargetRequest
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT `+requestCols+` FROM target_requests r JOIN users u ON u.id = r.user_id
			 ORDER BY r.id DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			tr, err := scanRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, tr)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ResolveTargetRequest marks a request approved or rejected. Approving only
// records the decision: creating the target and granting it stays an explicit
// administrator action.
func (s *Store) ResolveTargetRequest(ctx context.Context, actor Actor, id int64, approve bool) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var status string
		row := tx.QueryRowContext(ctx, `SELECT status FROM target_requests WHERE id = ?`, id)
		if err := row.Scan(&status); err != nil {
			return wrapNotFound(err, fmt.Sprintf("target request %d", id))
		}
		if RequestStatus(status) != RequestPending {
			return fmt.Errorf("%w: request is already %s", ErrConflict, status)
		}
		next := RequestRejected
		if approve {
			next = RequestApproved
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE target_requests SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?`,
			string(next), s.nowUnix(), actor.UserID, id); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "request.resolve", Result: string(next),
			Detail: fmt.Sprintf("request_id=%d", id),
		})
	})
}
