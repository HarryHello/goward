package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Config tunes the store.
type Config struct {
	// PortMin and PortMax bound the public port pool. Every rule holds one
	// port exclusively, even when TCP and UDP could technically share it.
	PortMin int
	PortMax int

	// AllowPrivateTargets permits loopback, private, link-local and metadata
	// addresses as targets. It exists for local development only and must
	// stay false in production.
	AllowPrivateTargets bool
	// SelfIPs are addresses belonging to this host. They are never valid
	// targets, otherwise a rule could forward to the relay itself.
	SelfIPs []string

	// BcryptCost is the password hashing cost. Zero means bcrypt.DefaultCost.
	BcryptCost int
	// BusyRetries bounds how often a write transaction is retried when
	// SQLite reports SQLITE_BUSY. Zero means 5.
	BusyRetries int
	// Now is the clock, overridable in tests.
	Now func() time.Time
}

// Store is the SQLite-backed data layer.
type Store struct {
	db  *sql.DB
	cfg Config
}

const schemaVersion = 1

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('admin','friend')),
  enabled       INTEGER NOT NULL DEFAULT 1,
  max_enabled   INTEGER NOT NULL,
  max_saved     INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS targets (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  protocol   TEXT NOT NULL CHECK (protocol IN ('tcp','udp')),
  ip         TEXT NOT NULL,
  port       INTEGER NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  enabled    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS target_grants (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_id  INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, target_id)
);

CREATE TABLE IF NOT EXISTS rules (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id),
  target_id     INTEGER NOT NULL REFERENCES targets(id),
  name          TEXT NOT NULL,
  public_port   INTEGER NOT NULL UNIQUE,
  desired_state TEXT NOT NULL CHECK (desired_state IN ('enabled','paused','deleting')),
  actual_state  TEXT NOT NULL CHECK (actual_state IN ('unknown','listening','stopped','failed')),
  version       INTEGER NOT NULL DEFAULT 1,
  last_error    TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rules_user ON rules(user_id);

CREATE TABLE IF NOT EXISTS audit_events (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  at                INTEGER NOT NULL,
  actor_id          INTEGER NOT NULL DEFAULT 0,
  actor_name        TEXT NOT NULL DEFAULT '',
  action            TEXT NOT NULL,
  rule_id           INTEGER NOT NULL DEFAULT 0,
  target_id         INTEGER NOT NULL DEFAULT 0,
  result            TEXT NOT NULL,
  snapshot_name     TEXT NOT NULL DEFAULT '',
  snapshot_protocol TEXT NOT NULL DEFAULT '',
  snapshot_port     INTEGER NOT NULL DEFAULT 0,
  detail            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_at ON audit_events(at);

CREATE TABLE IF NOT EXISTS target_requests (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  name        TEXT NOT NULL,
  protocol    TEXT NOT NULL CHECK (protocol IN ('tcp','udp')),
  host        TEXT NOT NULL,
  port        INTEGER NOT NULL,
  note        TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  created_at  INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  resolved_by INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS target_requests_user ON target_requests(user_id);
`

// Open opens (creating if needed) the database at path and applies migrations.
func Open(ctx context.Context, path string, cfg Config) (*Store, error) {
	if cfg.PortMin <= 0 || cfg.PortMax < cfg.PortMin || cfg.PortMax > 65535 {
		return nil, fmt.Errorf("%w: unusable port pool %d-%d", ErrValidation, cfg.PortMin, cfg.PortMax)
	}
	if cfg.BusyRetries <= 0 {
		cfg.BusyRetries = 5
	}
	if cfg.BcryptCost == 0 {
		cfg.BcryptCost = bcrypt.DefaultCost
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	// busy_timeout and foreign_keys are per physical connection; journal_mode
	// is persistent once set.
	dsn := fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)",
		path,
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// A single connection keeps transactions from borrowing a second one
	// from the same pool; HTTP handlers and the reconciler share it.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	s := &Store{db: db, cfg: cfg}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping reports whether the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// PortPool returns the configured public port range.
func (s *Store) PortPool() (int, int) { return s.cfg.PortMin, s.cfg.PortMax }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("store: migrate version: %w", err)
	}
	return nil
}

func (s *Store) nowTime() time.Time { return s.cfg.Now().UTC() }

func (s *Store) nowUnix() int64 { return s.nowTime().Unix() }

func unix(t int64) time.Time { return time.Unix(t, 0).UTC() }

// withTx runs fn inside a write transaction, retrying a bounded number of
// times when SQLite reports the database is busy. fn must only use tx: the
// pool has a single connection, so touching s.db inside would deadlock.
func (s *Store) withTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	var last error
	for attempt := 0; attempt <= s.cfg.BusyRetries; attempt++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				last = err
				sleepBackoff(attempt)
				continue
			}
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			if isBusy(err) {
				last = err
				sleepBackoff(attempt)
				continue
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			if isBusy(err) {
				last = err
				sleepBackoff(attempt)
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("store: database busy after %d retries: %w", s.cfg.BusyRetries, last)
}

func isBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func sleepBackoff(attempt int) {
	d := time.Duration(10*(attempt+1)) * time.Millisecond
	if d > 200*time.Millisecond {
		d = 200 * time.Millisecond
	}
	time.Sleep(d)
}

// scanner is satisfied by both *sql.Row and *sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

func wrapNotFound(err error, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrNotFound, what)
	}
	return err
}
