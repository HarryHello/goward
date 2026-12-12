// Package gost wraps the GOST v3 management API behind a narrow interface.
//
// Only this package talks to GOST. The behaviour below was measured against
// gost v3.3.3 (darwin/arm64) on 2026-12-12 and must be re-verified whenever the
// pinned GOST version changes:
//
//   - Endpoints are /config/services and /config/services/{name}. There is no
//     /api prefix unless api.pathPrefix is configured.
//   - Basic auth: missing or wrong credentials return HTTP 401.
//   - Create returns 200 {"msg":"OK"}. A duplicate name returns 400 {"code":40002}.
//     A bind failure returns 500 {"code":40003} and the service is not created.
//   - Deleting a missing service returns 400 {"code":40004}, never HTTP 404.
//   - Getting a missing service returns 200 {"data":null}, so existence must be
//     decided by data == null and never by the status code alone.
//   - An unknown route returns 404 with a plain-text body.
//   - Services created through the API do not survive a GOST restart, and GOST
//     does not write them back to its configuration file.
//   - GOST accepts a hostname as a forwarder target and accepts a service with
//     no addr (it then listens on a random port), so specs are validated here.
package gost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Protocol is the transport a rule forwards.
type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// NamePrefix is the namespace this project owns inside its dedicated GOST
// instance. Services outside it are never created, read or removed.
const NamePrefix = "relay-"

// ServiceName returns the stable GOST service name for a rule id.
func ServiceName(ruleID int64) string {
	return NamePrefix + strconv.FormatInt(ruleID, 10)
}

// BandwidthName is shared by every listener owned by one account.
func BandwidthName(userID int64) string {
	return "goward-bandwidth-" + strconv.FormatInt(userID, 10)
}

// OwnsName reports whether name is inside this project's namespace.
func OwnsName(name string) bool {
	return strings.HasPrefix(name, NamePrefix) && len(name) > len(NamePrefix)
}

// ServiceSpec is everything needed to create one forwarding service.
type ServiceSpec struct {
	// Name must satisfy OwnsName; see ServiceName.
	Name string
	// Listen is host:port. The port is mandatory; an empty host means all
	// interfaces.
	Listen string
	// Protocol is tcp or udp.
	Protocol Protocol
	// Target is a literal IP:port. Hostnames are rejected: targets are fixed
	// when saved and are never resolved by GOST.
	Target string
	// BandwidthLimiter refers to a named GOST limiter that already exists.
	BandwidthLimiter   string
	BandwidthUnlimited bool

	// UDPKeepalive and UDPIdleTTL apply to UDP listeners only.
	UDPKeepalive bool
	UDPIdleTTL   time.Duration
}

// ServiceState is the observed state of a service inside GOST.
type ServiceState struct {
	Name               string
	Addr               string
	Protocol           Protocol
	State              string
	Listening          bool
	LastEvent          string
	BandwidthLimiter   string
	BandwidthUnlimited bool
}

// Errors returned by Client implementations. Callers must tell them apart:
// only ErrNotFound may be used to conclude that a service no longer exists.
var (
	ErrNotFound     = errors.New("gost: service not found")
	ErrConflict     = errors.New("gost: service already exists")
	ErrBind         = errors.New("gost: listen failed")
	ErrInvalid      = errors.New("gost: invalid request")
	ErrUnauthorized = errors.New("gost: unauthorized")
	ErrUnavailable  = errors.New("gost: api unavailable")
)

// Client is the narrow surface the rest of the project may use.
//
// Implementations must not retry internally; the caller owns retry and backoff.
// Implementations must never log or return credentials.
type Client interface {
	// CreateService creates the service described by spec. It returns
	// ErrConflict when the name already exists and ErrBind when GOST could not
	// bind the listener.
	CreateService(ctx context.Context, spec ServiceSpec) error

	// DeleteService removes a service. It returns ErrNotFound only when GOST
	// itself confirms with business code 40004; a route 404, any other 400, a
	// timeout or an auth failure must never be reported as ErrNotFound.
	DeleteService(ctx context.Context, name string) error

	// GetService returns the observed state, or (nil, nil) when the service
	// does not exist.
	GetService(ctx context.Context, name string) (*ServiceState, error)

	// ListServices returns every service GOST knows about, including ones
	// outside this project's namespace; callers filter with OwnsName.
	ListServices(ctx context.Context) ([]ServiceState, error)

	// EnsureBandwidth creates or updates the shared ingress and egress limiter
	// for userID. The two directions are limited independently.
	EnsureBandwidth(ctx context.Context, userID int64, mbps int) error

	// Ping reports whether the management API is reachable and the credentials
	// are accepted.
	Ping(ctx context.Context) error
}

// HTTPConfig configures the HTTP implementation of Client.
type HTTPConfig struct {
	// BaseURL is the management API root, for example http://127.0.0.1:18080.
	BaseURL string
	// Username and Password are the Basic auth credentials.
	Username string
	Password string
	// Timeout bounds a single request. Zero means a package default.
	Timeout time.Duration
}

// ValidateName checks a service name used for lookup or removal.
func ValidateName(name string) error {
	if !OwnsName(name) {
		return fmt.Errorf("%w: name %q is outside the %q namespace", ErrInvalid, name, NamePrefix)
	}
	return nil
}

// ValidateSpec checks a spec before it is sent to GOST. Every implementation
// must call it: GOST itself accepts hostnames and missing addresses.
func ValidateSpec(spec ServiceSpec) error {
	if err := ValidateName(spec.Name); err != nil {
		return err
	}
	switch spec.Protocol {
	case ProtocolTCP, ProtocolUDP:
	default:
		return fmt.Errorf("%w: unsupported protocol %q", ErrInvalid, spec.Protocol)
	}
	if err := validateHostPort(spec.Listen, false); err != nil {
		return fmt.Errorf("%w: listen %v", ErrInvalid, err)
	}
	if err := validateHostPort(spec.Target, true); err != nil {
		return fmt.Errorf("%w: target %v", ErrInvalid, err)
	}
	return nil
}

func validateHostPort(addr string, requireIP bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q is not host:port", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%q has no usable port", addr)
	}
	if requireIP && net.ParseIP(host) == nil {
		return fmt.Errorf("%q must be a literal IP", host)
	}
	return nil
}
