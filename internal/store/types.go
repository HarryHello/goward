// Package store owns the SQLite database: accounts, sessions, approved
// targets, grants, rules and the audit trail.
//
// SQLite is the only durable source of rules. GOST is a projection that the
// reconciler brings in line with what is recorded here.
package store

import (
	"errors"
	"net"
	"strconv"
	"time"
)

// Role is a user's permission level.
type Role string

const (
	RoleAdmin  Role = "admin"
	RoleFriend Role = "friend"
)

// DesiredState is the recorded intent for a rule.
type DesiredState string

const (
	DesiredEnabled  DesiredState = "enabled"
	DesiredPaused   DesiredState = "paused"
	DesiredDeleting DesiredState = "deleting"
)

// ActualState is the last state confirmed against GOST.
type ActualState string

const (
	// ActualUnknown means the last operation against GOST confirmed nothing:
	// the rule may or may not still be listening.
	ActualUnknown ActualState = "unknown"
	// ActualListening means GOST confirmed the listener is up.
	ActualListening ActualState = "listening"
	// ActualStopped means GOST confirmed there is no listener.
	ActualStopped ActualState = "stopped"
	// ActualFailed means the last apply attempt failed in a way that proves
	// there is no listener, for example a bind conflict.
	ActualFailed ActualState = "failed"
)

// OccupiesEnabledSlot reports whether a rule counts against its owner's
// enabled quota. A rule that is enabled by intent, or that may still be
// listening, keeps its slot until GOST confirms it is gone.
func OccupiesEnabledSlot(desired DesiredState, actual ActualState) bool {
	return desired == DesiredEnabled || actual == ActualListening || actual == ActualUnknown
}

// Errors returned by the store. Callers match them with errors.Is.
var (
	ErrNotFound          = errors.New("store: not found")
	ErrForbidden         = errors.New("store: forbidden")
	ErrQuota             = errors.New("store: quota exceeded")
	ErrPortPoolExhausted = errors.New("store: port pool exhausted")
	ErrConflict          = errors.New("store: state conflict")
	ErrValidation        = errors.New("store: invalid input")
)

// Actor identifies who performs a change. UserID is 0 for the system.
type Actor struct {
	UserID int64
	Name   string
}

// SystemActor is used by the reconciler and by bootstrap commands.
var SystemActor = Actor{UserID: 0, Name: "system"}

// User is an account.
type User struct {
	ID         int64
	Username   string
	Role       Role
	Enabled    bool
	MaxEnabled int
	MaxSaved   int
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// NewUser describes an account to create.
type NewUser struct {
	Username   string
	Password   string
	Role       Role
	MaxEnabled int
	MaxSaved   int
}

// Session is a resolved web session.
type Session struct {
	User      User
	CSRFToken string
	ExpiresAt time.Time
}

// Target is an administrator-approved forwarding destination: one protocol,
// one fixed IP and one port.
type Target struct {
	ID        int64
	Name      string
	Protocol  string
	IP        string
	Port      int
	Note      string
	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Addr returns the fixed destination as ip:port.
func (t Target) Addr() string {
	return net.JoinHostPort(t.IP, strconv.Itoa(t.Port))
}

// NewTarget describes a target to create.
type NewTarget struct {
	Name     string
	Protocol string
	IP       string
	Port     int
	Note     string
}

// Rule is one forwarding rule: one owner, one approved target, one public port.
type Rule struct {
	ID         int64
	UserID     int64
	TargetID   int64
	Name       string
	PublicPort int
	Desired    DesiredState
	Actual     ActualState
	Version    int64
	LastError  string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// RuleView is a rule joined with the display fields the pages need.
type RuleView struct {
	Rule
	Username   string
	TargetName string
	Protocol   string
	TargetAddr string
}

// RuleSpec is what the reconciler needs to converge one rule.
type RuleSpec struct {
	RuleID     int64
	Version    int64
	Desired    DesiredState
	Actual     ActualState
	LastError  string
	PublicPort int
	Protocol   string
	TargetAddr string
	// Authorized is false once the owner is disabled, the target is disabled
	// or the grant was revoked. Such a rule must never be brought up.
	Authorized bool
}

// Usage is a user's current quota consumption.
type Usage struct {
	// Enabled counts rules that still occupy an enabled slot.
	Enabled int
	// Saved counts every rule the user owns, including paused and deleting
	// ones, because they still hold a port.
	Saved int
}

// AuditEvent is one immutable audit record. rule_id and target_id are
// historical references only: they deliberately carry no foreign key, so the
// trail survives the rows they point at.
type AuditEvent struct {
	ID               int64
	At               time.Time
	ActorID          int64
	ActorName        string
	Action           string
	RuleID           int64
	TargetID         int64
	Result           string
	SnapshotName     string
	SnapshotProtocol string
	SnapshotPort     int
	Detail           string
}
