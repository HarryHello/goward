package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const userCols = `id, username, role, enabled, requires_setup, max_enabled, max_saved, bandwidth_mbps, created_at, updated_at`

const MaxBandwidthMbps = 100_000

func scanUser(sc scanner, extra ...any) (User, error) {
	var (
		u               User
		role            string
		enabled         int
		created, update int64
	)
	fields := []any{&u.ID, &u.Username, &role, &enabled, &u.RequiresSetup, &u.MaxEnabled, &u.MaxSaved, &u.BandwidthMbps, &created, &update}
	if err := sc.Scan(append(fields, extra...)...); err != nil {
		return User{}, err
	}
	u.Role = Role(role)
	u.Enabled = enabled != 0
	u.CreatedAt = unix(created)
	u.UpdatedAt = unix(update)
	return u, nil
}

func getUser(ctx context.Context, tx *sql.Tx, id int64) (User, error) {
	row := tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if err != nil {
		return User{}, wrapNotFound(err, fmt.Sprintf("user %d", id))
	}
	return u, nil
}

func getUserByName(ctx context.Context, tx *sql.Tx, username string) (User, string, error) {
	var hash string
	row := tx.QueryRowContext(ctx, `SELECT `+userCols+`, password_hash FROM users WHERE username = ?`, username)
	u, err := scanUser(row, &hash)
	if err != nil {
		return User{}, "", wrapNotFound(err, "user "+username)
	}
	return u, hash, nil
}

func validateUsername(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("%w: username must be 1-64 characters", ErrValidation)
	}
	if strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("%w: username must not contain whitespace", ErrValidation)
	}
	return nil
}

func (s *Store) hashPassword(password string) (string, error) {
	if len(password) < 8 || len(password) > 72 {
		return "", fmt.Errorf("%w: password must be 8-72 bytes", ErrValidation)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), s.cfg.BcryptCost)
	if err != nil {
		return "", fmt.Errorf("store: hash password: %w", err)
	}
	return string(h), nil
}

// requireAdmin verifies that actor is an enabled administrator.
func (s *Store) requireAdmin(ctx context.Context, tx *sql.Tx, actor Actor) error {
	if actor.UserID == 0 {
		return fmt.Errorf("%w: administrator required", ErrForbidden)
	}
	u, err := getUser(ctx, tx, actor.UserID)
	if err != nil {
		return fmt.Errorf("%w: administrator required", ErrForbidden)
	}
	if !u.Enabled || u.RequiresSetup || u.Role != RoleAdmin {
		return fmt.Errorf("%w: administrator required", ErrForbidden)
	}
	return nil
}

// BootstrapAdmin creates the first administrator. It refuses to run once any
// account exists, so it can only be used for initial setup.
func (s *Store) BootstrapAdmin(ctx context.Context, username, password string) (User, error) {
	if err := validateUsername(username); err != nil {
		return User{}, err
	}
	return s.bootstrapAdmin(ctx, username, false, func() (string, error) { return password, nil })
}

const InitialAdminUsername = "admin"

// EnsureInitialAdmin provisions the first account on an empty database. The
// supplied password function runs only after this transaction has reserved the
// account, so another process cannot provision competing credentials.
func (s *Store) EnsureInitialAdmin(ctx context.Context, password func() (string, error)) (pending bool, err error) {
	_, err = s.bootstrapAdmin(ctx, InitialAdminUsername, true, password)
	if errors.Is(err, ErrConflict) {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE requires_setup = 1)`).Scan(&pending)
		return pending, err
	}
	return err == nil, err
}

func (s *Store) bootstrapAdmin(ctx context.Context, username string, requiresSetup bool, password func() (string, error)) (User, error) {
	var out User
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now := s.nowUnix()
		var id int64
		err := tx.QueryRowContext(ctx, `
			INSERT INTO users (username, password_hash, role, requires_setup, max_enabled, max_saved, created_at, updated_at)
			SELECT ?, '', ?, ?, 100, 100, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)
			RETURNING id`, username, string(RoleAdmin), boolToInt(requiresSetup), now, now).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: an account already exists", ErrConflict)
		}
		if err != nil {
			return err
		}
		plain, err := password()
		if err != nil {
			return err
		}
		hash, err := s.hashPassword(plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id); err != nil {
			return err
		}
		out, err = getUser(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: 0, ActorName: SystemActor.Name,
			Action: "user.bootstrap", Result: "ok", SnapshotName: username,
		})
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// CompleteInitialAdminSetup replaces both credentials and revokes every
// session acquired with the initial password in the same transaction.
func (s *Store) CompleteInitialAdminSetup(ctx context.Context, userID int64, username, password string) error {
	if err := validateUsername(username); err != nil {
		return err
	}
	hash, err := s.hashPassword(password)
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var previousHash string
		row := tx.QueryRowContext(ctx, `SELECT `+userCols+`, password_hash FROM users WHERE id = ?`, userID)
		u, err := scanUser(row, &previousHash)
		if err != nil {
			return wrapNotFound(err, "initial administrator")
		}
		if !u.Enabled || !u.RequiresSetup || u.Role != RoleAdmin {
			return ErrForbidden
		}
		if strings.EqualFold(username, u.Username) || bcrypt.CompareHashAndPassword([]byte(previousHash), []byte(password)) == nil {
			return ErrInitialCredentials
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET username = ?, password_hash = ?, requires_setup = 0, updated_at = ? WHERE id = ?`,
			username, hash, s.nowUnix(), userID); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("%w: username is already used", ErrConflict)
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			ActorID: userID, ActorName: username, Action: "user.setup", Result: "ok", SnapshotName: username,
		})
	})
}

// CreateUser adds an account. Only an administrator may call it.
func (s *Store) CreateUser(ctx context.Context, actor Actor, nu NewUser) (User, error) {
	if err := validateUsername(nu.Username); err != nil {
		return User{}, err
	}
	if nu.Role != RoleAdmin && nu.Role != RoleFriend {
		return User{}, fmt.Errorf("%w: unknown role %q", ErrValidation, nu.Role)
	}
	if nu.MaxEnabled < 0 || nu.MaxSaved < 0 || nu.BandwidthMbps < 0 || nu.BandwidthMbps > MaxBandwidthMbps {
		return User{}, fmt.Errorf("%w: invalid account limits", ErrValidation)
	}
	hash, err := s.hashPassword(nu.Password)
	if err != nil {
		return User{}, err
	}
	var out User
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		now := s.nowUnix()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, password_hash, role, enabled, max_enabled, max_saved, bandwidth_mbps, created_at, updated_at)
			 VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`,
			nu.Username, hash, string(nu.Role), nu.MaxEnabled, nu.MaxSaved, nu.BandwidthMbps, now, now)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("%w: username %q already exists", ErrConflict, nu.Username)
			}
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		out, err = getUser(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "user.create", Result: "ok", SnapshotName: nu.Username,
			Detail: fmt.Sprintf("role=%s max_enabled=%d max_saved=%d bandwidth_mbps=%d",
				nu.Role, nu.MaxEnabled, nu.MaxSaved, nu.BandwidthMbps),
		})
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// ListUsers returns every account. Administrators only.
func (s *Store) ListUsers(ctx context.Context, actor Actor) ([]User, error) {
	var out []User
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanUser(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetUser returns one account. Administrators may read anyone; other users
// may only read themselves.
func (s *Store) GetUser(ctx context.Context, actor Actor, id int64) (User, error) {
	var out User
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != id {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		u, err := getUser(ctx, tx, id)
		if err != nil {
			return err
		}
		out = u
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// UsageFor returns the current quota consumption of a user.
func (s *Store) UsageFor(ctx context.Context, actor Actor, userID int64) (Usage, error) {
	var out Usage
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		u, err := usageFor(ctx, tx, userID)
		if err != nil {
			return err
		}
		out = u
		return nil
	})
	if err != nil {
		return Usage{}, err
	}
	return out, nil
}

func usageFor(ctx context.Context, tx *sql.Tx, userID int64) (Usage, error) {
	var u Usage
	row := tx.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM rules
			  WHERE user_id = ?
			    AND (desired_state = 'enabled' OR actual_state IN ('listening','unknown'))),
			(SELECT COUNT(*) FROM rules WHERE user_id = ?)`,
		userID, userID)
	if err := row.Scan(&u.Enabled, &u.Saved); err != nil {
		return Usage{}, err
	}
	return u, nil
}

// SetUserEnabled enables or disables an account. Disabling revokes every web
// session and, in the same transaction, queues the account's live rules for
// shutdown by flipping their desired state to paused.
func (s *Store) SetUserEnabled(ctx context.Context, actor Actor, userID int64, enabled bool) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if u.Enabled == enabled {
			return fmt.Errorf("%w: user is already %s", ErrConflict, stateWord(enabled))
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx, `UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?`,
			boolToInt(enabled), now, userID); err != nil {
			return err
		}
		action := "user.enable"
		if !enabled {
			action = "user.disable"
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
				return err
			}
			if _, err := s.cascadePause(ctx, tx, actor, "user.disable", `r.user_id = ?`, []any{userID}); err != nil {
				return err
			}
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: action, Result: "ok", SnapshotName: u.Username,
		})
	})
}

// SetUserQuotas changes the enabled and saved limits. Lowering a limit below
// current usage is refused: the caller must pause or delete rules first.
func (s *Store) SetUserQuotas(ctx context.Context, actor Actor, userID int64, maxEnabled, maxSaved int) error {
	return s.setUserLimits(ctx, actor, userID, maxEnabled, maxSaved, nil)
}

// SetUserLimits changes the account's rule counts and shared bandwidth limit.
func (s *Store) SetUserLimits(ctx context.Context, actor Actor, userID int64, maxEnabled, maxSaved, bandwidthMbps int) error {
	if bandwidthMbps < 0 || bandwidthMbps > MaxBandwidthMbps {
		return fmt.Errorf("%w: invalid bandwidth limit", ErrValidation)
	}
	return s.setUserLimits(ctx, actor, userID, maxEnabled, maxSaved, &bandwidthMbps)
}

func (s *Store) setUserLimits(ctx context.Context, actor Actor, userID int64, maxEnabled, maxSaved int, bandwidthMbps *int) error {
	if maxEnabled < 0 || maxSaved < 0 {
		return fmt.Errorf("%w: quotas must not be negative", ErrValidation)
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := s.requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		usage, err := usageFor(ctx, tx, userID)
		if err != nil {
			return err
		}
		if maxEnabled < usage.Enabled {
			return fmt.Errorf("%w: enabled limit %d is below current usage %d; pause rules first",
				ErrQuota, maxEnabled, usage.Enabled)
		}
		if maxSaved < usage.Saved {
			return fmt.Errorf("%w: saved limit %d is below current usage %d; delete rules first",
				ErrQuota, maxSaved, usage.Saved)
		}
		bandwidth := u.BandwidthMbps
		if bandwidthMbps != nil {
			bandwidth = *bandwidthMbps
		}
		now := s.nowUnix()
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET max_enabled = ?, max_saved = ?, bandwidth_mbps = ?, updated_at = ? WHERE id = ?`,
			maxEnabled, maxSaved, bandwidth, now, userID); err != nil {
			return err
		}
		if bandwidth != u.BandwidthMbps {
			if _, err := tx.ExecContext(ctx,
				`UPDATE rules SET version = version + 1, updated_at = ? WHERE user_id = ?`,
				now, userID); err != nil {
				return err
			}
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			At: s.nowTime(), ActorID: actor.UserID, ActorName: actor.Name,
			Action: "user.quotas", Result: "ok", SnapshotName: u.Username,
			Detail: fmt.Sprintf("max_enabled=%d max_saved=%d bandwidth_mbps=%d", maxEnabled, maxSaved, bandwidth),
		})
	})
}

// Authenticate verifies a username and password and returns the account.
// Disabled accounts and unknown usernames are indistinguishable to the caller.
func (s *Store) Authenticate(ctx context.Context, username, password string) (*User, error) {
	var out User
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		u, hash, err := getUserByName(ctx, tx, username)
		if err != nil {
			return fmt.Errorf("%w: invalid credentials", ErrForbidden)
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
			return fmt.Errorf("%w: invalid credentials", ErrForbidden)
		}
		if !u.Enabled {
			return fmt.Errorf("%w: invalid credentials", ErrForbidden)
		}
		out = u
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("store: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// CreateSession issues a session for an authenticated account. Recheck its
// setup state so a concurrent credential change cannot revive a stale login.
func (s *Store) CreateSession(ctx context.Context, authenticated User, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	csrf, err := randomToken()
	if err != nil {
		return "", err
	}
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		u, err := getUser(ctx, tx, authenticated.ID)
		if err != nil {
			return err
		}
		if !u.Enabled || u.Username != authenticated.Username || u.RequiresSetup != authenticated.RequiresSetup {
			return fmt.Errorf("%w: account changed after authentication", ErrForbidden)
		}
		now := s.nowUnix()
		_, err = tx.ExecContext(ctx,
			`INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
			u.ID, hashToken(token), csrf, now+int64(ttl.Seconds()), now)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Session resolves a session token. Expired sessions are deleted and
// reported as not found.
func (s *Store) Session(ctx context.Context, token string) (*Session, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: session", ErrNotFound)
	}
	var out Session
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var (
			userID    int64
			csrf      string
			expiresAt int64
		)
		row := tx.QueryRowContext(ctx,
			`SELECT user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?`, hashToken(token))
		if err := row.Scan(&userID, &csrf, &expiresAt); err != nil {
			return wrapNotFound(err, "session")
		}
		if expiresAt <= s.nowUnix() {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token)); err != nil {
				return err
			}
			return fmt.Errorf("%w: session expired", ErrNotFound)
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !u.Enabled {
			return fmt.Errorf("%w: account is disabled", ErrForbidden)
		}
		out = Session{User: u, CSRFToken: csrf, ExpiresAt: unix(expiresAt)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteSession revokes one session. Deleting an unknown token is not an error.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
		return err
	})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func stateWord(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}
