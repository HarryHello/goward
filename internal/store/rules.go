package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const ruleCols = `id, user_id, target_id, name, public_port, desired_state, actual_state, version, last_error, created_at, updated_at`

func scanRule(sc scanner) (Rule, error) {
	var (
		r               Rule
		desired, actual string
		created, update int64
	)
	if err := sc.Scan(&r.ID, &r.UserID, &r.TargetID, &r.Name, &r.PublicPort,
		&desired, &actual, &r.Version, &r.LastError, &created, &update); err != nil {
		return Rule{}, err
	}
	r.Desired = DesiredState(desired)
	r.Actual = ActualState(actual)
	r.CreatedAt = unix(created)
	r.UpdatedAt = unix(update)
	return r, nil
}

func getRule(ctx context.Context, tx *sql.Tx, id int64) (Rule, error) {
	row := tx.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM rules WHERE id = ?`, id)
	r, err := scanRule(row)
	if err != nil {
		return Rule{}, wrapNotFound(err, fmt.Sprintf("rule %d", id))
	}
	return r, nil
}

// authorizeRule loads a rule and checks that actor may act on it: the owner,
// or an administrator.
func (s *Store) authorizeRule(ctx context.Context, tx *sql.Tx, actor Actor, ruleID int64) (Rule, error) {
	r, err := getRule(ctx, tx, ruleID)
	if err != nil {
		return Rule{}, err
	}
	if actor.UserID != 0 && actor.UserID == r.UserID {
		return r, nil
	}
	if err := s.requireAdmin(ctx, tx, actor); err != nil {
		return Rule{}, fmt.Errorf("%w: rule %d belongs to another account", ErrForbidden, ruleID)
	}
	return r, nil
}

// requireRuleUsable checks that the rule may be brought up right now: the
// owner and the target must both be enabled and the grant must still exist.
func (s *Store) requireRuleUsable(ctx context.Context, tx *sql.Tx, r Rule) error {
	owner, err := getUser(ctx, tx, r.UserID)
	if err != nil {
		return err
	}
	if !owner.Enabled {
		return fmt.Errorf("%w: account is disabled", ErrForbidden)
	}
	t, err := getTarget(ctx, tx, r.TargetID)
	if err != nil {
		return err
	}
	if !t.Enabled {
		return fmt.Errorf("%w: target is disabled", ErrForbidden)
	}
	if t.OwnerID != 0 {
		if t.OwnerID != owner.ID {
			return ErrForbidden
		}
		return s.validateChannelIP(t.IP)
	}
	ok, err := hasGrant(ctx, tx, r.UserID, r.TargetID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: target is no longer granted", ErrForbidden)
	}
	return nil
}

func (s *Store) allocatePort(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT public_port FROM rules`)
	if err != nil {
		return 0, err
	}
	used := make(map[int]bool)
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		used[p] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	portRange, err := readPortRange(ctx, tx)
	if err != nil {
		return 0, err
	}
	for p := portRange.Min; p <= portRange.Max; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("%w: no free port in %d-%d", ErrPortPoolExhausted, portRange.Min, portRange.Max)
}

// CreateRule reserves a public port and records a paused rule. Nothing is
// listening until the rule is enabled and the reconciler has applied it.
func (s *Store) CreateRule(ctx context.Context, actor Actor, userID, targetID int64, name string) (Rule, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return Rule{}, fmt.Errorf("%w: rule name must be 1-64 characters", ErrValidation)
	}
	var out Rule
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != 0 && actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		owner, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !owner.Enabled {
			return fmt.Errorf("%w: account is disabled", ErrForbidden)
		}
		t, err := getTarget(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if !t.Enabled || t.OwnerID != 0 {
			return fmt.Errorf("%w: target is disabled", ErrForbidden)
		}
		granted, err := hasGrant(ctx, tx, userID, targetID)
		if err != nil {
			return err
		}
		if !granted {
			return fmt.Errorf("%w: target is not granted to this account", ErrForbidden)
		}
		out, err = s.insertRule(ctx, tx, actor, owner, t, name, false)
		return err
	})
	if err != nil {
		return Rule{}, err
	}
	return out, nil
}

func (s *Store) insertRule(ctx context.Context, tx *sql.Tx, actor Actor, owner User, target Target, name string, start bool) (Rule, error) {
	usage, err := usageFor(ctx, tx, owner.ID)
	if err != nil {
		return Rule{}, err
	}
	if usage.Saved >= owner.MaxSaved {
		return Rule{}, fmt.Errorf("%w: saved limit %d reached", ErrQuota, owner.MaxSaved)
	}
	desired := DesiredPaused
	if start {
		if usage.Enabled >= owner.MaxEnabled {
			return Rule{}, ErrEnabledQuota
		}
		desired = DesiredEnabled
	}
	port, err := s.allocatePort(ctx, tx)
	if err != nil {
		return Rule{}, err
	}
	now := s.nowUnix()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO rules (user_id, target_id, name, public_port, desired_state, actual_state, version, last_error, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 1, '', ?, ?)`,
		owner.ID, target.ID, name, port, desired, ActualStopped, now, now)
	if err != nil {
		return Rule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Rule{}, err
	}
	detail := ""
	if target.OwnerID != 0 {
		detail = "target=" + target.DisplayAddr() + " state=" + string(desired)
		if actor.UserID != owner.ID {
			detail += " user_id=" + strconv.FormatInt(owner.ID, 10)
		}
	}
	if err := s.insertAudit(ctx, tx, AuditEvent{
		ActorID: actor.UserID, ActorName: actor.Name, Action: "rule.create",
		RuleID: id, TargetID: target.ID, Result: "ok", SnapshotName: name,
		SnapshotProtocol: target.Protocol, SnapshotPort: port, Detail: detail,
	}); err != nil {
		return Rule{}, err
	}
	return getRule(ctx, tx, id)
}

// EnableRule records the intent to listen. Quota, authorisation and port
// reservation are all checked inside one write transaction; no network call
// happens here.
func (s *Store) EnableRule(ctx context.Context, actor Actor, ruleID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, ruleID)
		if err != nil {
			return err
		}
		if r.Desired == DesiredDeleting {
			return fmt.Errorf("%w: rule is being deleted", ErrConflict)
		}
		if r.Desired == DesiredEnabled {
			return fmt.Errorf("%w: rule is already enabled", ErrConflict)
		}
		if err := s.requireRuleUsable(ctx, tx, r); err != nil {
			return err
		}
		owner, err := getUser(ctx, tx, r.UserID)
		if err != nil {
			return err
		}
		if !OccupiesEnabledSlot(r.Desired, r.Actual) {
			usage, err := usageFor(ctx, tx, r.UserID)
			if err != nil {
				return err
			}
			if usage.Enabled >= owner.MaxEnabled {
				return ErrEnabledQuota
			}
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET desired_state = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			string(DesiredEnabled), now, ruleID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "rule.enable", RuleID: ruleID, TargetID: r.TargetID, Result: "ok",
			SnapshotName: r.Name, SnapshotPort: r.PublicPort,
		})
	})
}

// PauseRule records the intent to stop listening. The port stays reserved and
// the rule keeps counting against the saved limit until it is deleted.
func (s *Store) PauseRule(ctx context.Context, actor Actor, ruleID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, ruleID)
		if err != nil {
			return err
		}
		if r.Desired == DesiredDeleting {
			return fmt.Errorf("%w: rule is being deleted", ErrConflict)
		}
		if r.Desired == DesiredPaused {
			return fmt.Errorf("%w: rule is already paused", ErrConflict)
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET desired_state = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			string(DesiredPaused), now, ruleID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "rule.pause", RuleID: ruleID, TargetID: r.TargetID, Result: "ok",
			SnapshotName: r.Name, SnapshotPort: r.PublicPort,
		})
	})
}

// DeleteRule records the intent to delete. The row and its port survive until
// the reconciler confirms the GOST service is really gone; until then the
// rule cannot be enabled again.
func (s *Store) DeleteRule(ctx context.Context, actor Actor, ruleID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, ruleID)
		if err != nil {
			return err
		}
		if r.Desired == DesiredDeleting {
			return fmt.Errorf("%w: rule is already being deleted", ErrConflict)
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET desired_state = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			string(DesiredDeleting), now, ruleID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "rule.delete", RuleID: ruleID, TargetID: r.TargetID, Result: "ok",
			SnapshotName: r.Name, SnapshotPort: r.PublicPort,
		})
	})
}

// RenameRule changes the display name of a rule.
func (s *Store) RenameRule(ctx context.Context, actor Actor, ruleID int64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("%w: rule name must be 1-64 characters", ErrValidation)
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, ruleID)
		if err != nil {
			return err
		}
		if r.Desired == DesiredDeleting {
			return fmt.Errorf("%w: rule is being deleted", ErrConflict)
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET name = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			name, now, ruleID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "rule.rename", RuleID: ruleID, TargetID: r.TargetID, Result: "ok",
			SnapshotName: name, SnapshotPort: r.PublicPort,
			Detail: "was " + r.Name,
		})
	})
}

// ChangeRuleTarget points a rule at a different approved target, keeping its
// port. The rule must be paused and confirmed stopped first, and the new
// target must be granted and enabled.
func (s *Store) ChangeRuleTarget(ctx context.Context, actor Actor, ruleID, targetID int64) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, ruleID)
		if err != nil {
			return err
		}
		if r.Desired != DesiredPaused {
			return fmt.Errorf("%w: pause the rule before changing its target", ErrConflict)
		}
		if r.Actual != ActualStopped {
			return fmt.Errorf("%w: wait until the listener is confirmed stopped", ErrConflict)
		}
		if r.TargetID == targetID {
			return fmt.Errorf("%w: rule already uses this target", ErrConflict)
		}
		t, err := getTarget(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if !t.Enabled || t.OwnerID != 0 {
			return fmt.Errorf("%w: target is disabled", ErrForbidden)
		}
		granted, err := hasGrant(ctx, tx, r.UserID, targetID)
		if err != nil {
			return err
		}
		if !granted {
			return fmt.Errorf("%w: target is not granted to this account", ErrForbidden)
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET target_id = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			targetID, now, ruleID); err != nil {
			return err
		}
		if err := deleteUnusedChannelTarget(ctx, tx, r.TargetID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "rule.retarget", RuleID: ruleID, TargetID: targetID, Result: "ok",
			SnapshotName: r.Name, SnapshotProtocol: t.Protocol, SnapshotPort: r.PublicPort,
			Detail: fmt.Sprintf("was target_id=%d", r.TargetID),
		})
	})
}

// RecordActual writes back the observed state of a rule, but only if the rule
// still has the version the caller started from. A false result means the
// observation is stale and must be discarded.
func (s *Store) RecordActual(ctx context.Context, ruleID, version int64, actual ActualState, lastError string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE rules SET actual_state = ?, last_error = ?, updated_at = ? WHERE id = ? AND version = ?`,
		string(actual), lastError, s.nowUnix(), ruleID, version)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// HardDeleteRule removes a rule once GOST has confirmed its service is gone.
// It is version-guarded, so a late result cannot delete a rule whose intent
// changed in the meantime. The audit trail survives the row.
func (s *Store) HardDeleteRule(ctx context.Context, ruleID, version int64) (bool, error) {
	var deleted bool
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM rules WHERE id = ?`, ruleID)
		r, err := scanRule(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		var protocol string
		if err := tx.QueryRowContext(ctx, `SELECT protocol FROM targets WHERE id = ?`, r.TargetID).Scan(&protocol); err != nil {
			protocol = ""
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM rules WHERE id = ? AND version = ?`, ruleID, version)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if err := deleteUnusedChannelTarget(ctx, tx, r.TargetID); err != nil {
			return err
		}
		deleted = true
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: SystemActor.UserID, ActorName: SystemActor.Name,
			Action: "rule.deleted", RuleID: ruleID, TargetID: r.TargetID, Result: "ok",
			SnapshotName: r.Name, SnapshotProtocol: protocol, SnapshotPort: r.PublicPort,
			Detail: "gost service removal confirmed",
		})
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

const ruleViewSelect = `
	SELECT r.id, r.user_id, r.target_id, r.name, r.public_port, r.desired_state, r.actual_state,
	       r.version, r.last_error, r.created_at, r.updated_at,
	       u.username, t.name, t.protocol, t.ip, t.port, t.host
	FROM rules r
	JOIN users u ON u.id = r.user_id
	JOIN targets t ON t.id = r.target_id`

func scanRuleView(sc scanner) (RuleView, error) {
	var (
		v               RuleView
		desired, actual string
		created, update int64
		ip, host        string
		targetPort      int
	)
	if err := sc.Scan(&v.ID, &v.UserID, &v.TargetID, &v.Name, &v.PublicPort,
		&desired, &actual, &v.Version, &v.LastError, &created, &update,
		&v.Username, &v.TargetName, &v.Protocol, &ip, &targetPort, &host); err != nil {
		return RuleView{}, err
	}
	v.Desired = DesiredState(desired)
	v.Actual = ActualState(actual)
	v.CreatedAt = unix(created)
	v.UpdatedAt = unix(update)
	v.TargetAddr = net.JoinHostPort(ip, strconv.Itoa(targetPort))
	if host != "" {
		v.Destination = net.JoinHostPort(host, strconv.Itoa(targetPort))
	}
	return v, nil
}

// ListRulesForUser returns the rules of one account, newest first.
func (s *Store) ListRulesForUser(ctx context.Context, actor Actor, userID int64) ([]RuleView, error) {
	var out []RuleView
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != 0 && actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, ruleViewSelect+` WHERE r.user_id = ? ORDER BY r.id DESC`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanRuleView(rows)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListRules returns every rule. Administrators only.
func (s *Store) ListRules(ctx context.Context, actor Actor) ([]RuleView, error) {
	var out []RuleView
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, ruleViewSelect+` ORDER BY r.id DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanRuleView(rows)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleView returns one rule with its display fields, enforcing ownership.
func (s *Store) GetRuleView(ctx context.Context, actor Actor, ruleID int64) (RuleView, error) {
	var out RuleView
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.authorizeRule(ctx, tx, actor, ruleID); err != nil {
			return err
		}
		row := tx.QueryRowContext(ctx, ruleViewSelect+` WHERE r.id = ?`, ruleID)
		v, err := scanRuleView(row)
		if err != nil {
			return wrapNotFound(err, fmt.Sprintf("rule %d", ruleID))
		}
		out = v
		return nil
	})
	if err != nil {
		return RuleView{}, err
	}
	return out, nil
}

// ListRulesForConvergence returns every rule together with whether it is still
// authorised, which is what the reconciler needs to rebuild or tear down
// listeners after a restart.
func (s *Store) ListRulesForConvergence(ctx context.Context) ([]RuleSpec, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.version, r.desired_state, r.actual_state, r.last_error, r.public_port,
		       u.id, u.bandwidth_mbps, t.protocol, t.ip, t.port, t.owner_user_id,
		       (u.enabled = 1 AND t.enabled = 1 AND (
		            t.owner_user_id = r.user_id OR (t.owner_user_id = 0 AND EXISTS (
		                SELECT 1 FROM target_grants g
		                WHERE g.user_id = r.user_id AND g.target_id = r.target_id)))) AS authorized
		FROM rules r
		JOIN users u ON u.id = r.user_id
		JOIN targets t ON t.id = r.target_id
		ORDER BY r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RuleSpec
	for rows.Next() {
		var (
			spec            RuleSpec
			desired, actual string
			ip              string
			targetPort      int
			authorized      int
			targetOwner     int64
		)
		if err := rows.Scan(&spec.RuleID, &spec.Version, &desired, &actual, &spec.LastError, &spec.PublicPort,
			&spec.UserID, &spec.BandwidthMbps, &spec.Protocol, &ip, &targetPort, &targetOwner, &authorized); err != nil {
			return nil, err
		}
		spec.Desired = DesiredState(desired)
		spec.Actual = ActualState(actual)
		spec.TargetAddr = net.JoinHostPort(ip, strconv.Itoa(targetPort))
		spec.Authorized = authorized != 0 && (targetOwner == 0 || s.validateChannelIP(ip) == nil)
		out = append(out, spec)
	}
	return out, rows.Err()
}

// cascadePause flips every affected rule that is enabled or may still be
// listening to paused, bumps its version and records an audit row. Rules that
// are already being deleted keep deleting.
func (s *Store) cascadePause(ctx context.Context, tx *sql.Tx, actor Actor, action, where string, args []any) (int, error) {
	q := `
		SELECT r.id, r.name, r.public_port, r.target_id, r.version, t.protocol
		FROM rules r
		JOIN targets t ON t.id = r.target_id
		WHERE (r.desired_state = 'enabled' OR r.actual_state IN ('listening','unknown'))
		  AND ` + where
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	type affected struct {
		id, version int64
		name        string
		port        int
		targetID    int64
		protocol    string
	}
	var list []affected
	for rows.Next() {
		var a affected
		if err := rows.Scan(&a.id, &a.name, &a.port, &a.targetID, &a.version, &a.protocol); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	now := s.nowUnix()
	count := 0
	for _, a := range list {
		res, err := tx.ExecContext(ctx,
			`UPDATE rules SET desired_state = 'paused', version = version + 1, updated_at = ?
			 WHERE id = ? AND version = ? AND desired_state != 'deleting'`,
			now, a.id, a.version)
		if err != nil {
			return count, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return count, err
		}
		if n == 0 {
			continue
		}
		count++
		if err := s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: action + ".pause", RuleID: a.id, TargetID: a.targetID, Result: "paused",
			SnapshotName: a.name, SnapshotProtocol: a.protocol, SnapshotPort: a.port,
		}); err != nil {
			return count, err
		}
	}
	return count, nil
}
