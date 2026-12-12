package store

import (
	"context"
	"database/sql"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type NewChannel struct {
	Name        string
	Destination string
	Protocol    string
	Start       bool
}

// CreateChannel records an owner-only target and allocates one public port in
// the same transaction as the account's quota checks.
func (s *Store) CreateChannel(ctx context.Context, actor Actor, input NewChannel) (Rule, error) {
	return s.CreateChannelForUser(ctx, actor, actor.UserID, input)
}

// CreateChannelForUser lets an administrator create a channel using the
// owner's quotas. A regular account can only create its own channels.
func (s *Store) CreateChannelForUser(ctx context.Context, actor Actor, userID int64, input NewChannel) (Rule, error) {
	if actor.UserID <= 0 || userID <= 0 {
		return Rule{}, ErrForbidden
	}
	if actor.UserID != userID {
		owner, err := s.GetUser(ctx, actor, userID)
		if err != nil {
			return Rule{}, err
		}
		if !owner.Enabled {
			return Rule{}, ErrForbidden
		}
	}
	name := strings.TrimSpace(input.Name)
	if len(name) > 64 {
		return Rule{}, ErrValidation
	}
	target, err := s.resolveChannelTarget(ctx, input.Protocol, input.Destination)
	if err != nil {
		return Rule{}, err
	}
	if name == "" {
		name = target.DisplayAddr()
		if len(name) > 64 {
			name = name[:61] + "..."
		}
	}
	target.OwnerID = userID
	var rule Rule
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		if actor.UserID != userID {
			if err := s.requireAdmin(ctx, tx, actor); err != nil {
				return err
			}
		}
		owner, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !owner.Enabled {
			return ErrForbidden
		}
		target.ID, err = s.insertChannelTarget(ctx, tx, target)
		if err != nil {
			return err
		}
		rule, err = s.insertRule(ctx, tx, actor, owner, target, name, input.Start)
		return err
	})
	if err != nil {
		return Rule{}, err
	}
	return rule, nil
}

// ChangeChannelTarget replaces the destination without releasing the channel's
// port. Retargeting is only allowed after the old listener is confirmed gone.
func (s *Store) ChangeChannelTarget(ctx context.Context, actor Actor, id int64, protocol, destination string) error {
	view, err := s.GetRuleView(ctx, actor, id)
	if err != nil {
		return err
	}
	if view.Desired != DesiredPaused || view.Actual != ActualStopped {
		return ErrConflict
	}
	target, err := s.resolveChannelTarget(ctx, protocol, destination)
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		r, err := s.authorizeRule(ctx, tx, actor, id)
		if err != nil {
			return err
		}
		if r.Version != view.Version || r.Desired != DesiredPaused || r.Actual != ActualStopped {
			return ErrConflict
		}
		owner, err := getUser(ctx, tx, r.UserID)
		if err != nil {
			return err
		}
		if !owner.Enabled {
			return ErrForbidden
		}
		target.OwnerID = r.UserID
		target.ID, err = s.insertChannelTarget(ctx, tx, target)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE rules SET target_id = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			target.ID, s.nowUnix(), id); err != nil {
			return err
		}
		if err := deleteUnusedChannelTarget(ctx, tx, r.TargetID); err != nil {
			return err
		}
		return s.insertAudit(ctx, tx, AuditEvent{
			ActorID: actor.UserID, ActorName: actor.Name, Action: "rule.retarget",
			RuleID: id, TargetID: target.ID, Result: "ok", SnapshotName: r.Name,
			SnapshotProtocol: target.Protocol, SnapshotPort: r.PublicPort,
			Detail: "target=" + target.DisplayAddr(),
		})
	})
}

func (s *Store) insertChannelTarget(ctx context.Context, tx *sql.Tx, target Target) (int64, error) {
	now := s.nowUnix()
	res, err := tx.ExecContext(ctx, `
		INSERT INTO targets (owner_user_id, name, protocol, host, ip, port, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		target.OwnerID, target.DisplayAddr(), target.Protocol, target.Host, target.IP, target.Port, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func deleteUnusedChannelTarget(ctx context.Context, tx *sql.Tx, targetID int64) error {
	_, err := tx.ExecContext(ctx, `
		DELETE FROM targets WHERE id = ? AND owner_user_id <> 0
		    AND NOT EXISTS (SELECT 1 FROM rules WHERE target_id = targets.id)`, targetID)
	return err
}

func (s *Store) resolveChannelTarget(ctx context.Context, protocol, destination string) (Target, error) {
	if protocol != "tcp" && protocol != "udp" {
		return Target{}, ErrValidation
	}
	host, rawPort, err := net.SplitHostPort(strings.TrimSpace(destination))
	if err != nil || host == "" {
		return Target{}, ErrTargetAddress
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return Target{}, ErrTargetAddress
	}

	var candidates []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return Target{}, ErrTargetAddress
		}
		host = ip.Unmap().String()
		candidates = []netip.Addr{ip}
	} else {
		host = canonicalHostname(host)
		if !validTargetHostname(host) {
			return Target{}, ErrTargetAddress
		}
		if host == canonicalHostname(s.cfg.PublicHost) {
			return Target{}, ErrTargetNetwork
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		candidates, err = s.cfg.LookupNetIP(ctx, "ip", host+".")
		if err != nil || len(candidates) == 0 {
			return Target{}, ErrTargetDNS
		}
	}

	// Check the whole DNS answer before choosing an address. Only a validated
	// IP is ever sent to GOST, so subsequent DNS changes cannot change routing.
	var chosen netip.Addr
	for _, candidate := range candidates {
		ip := candidate.Unmap()
		if err := s.validateChannelIP(ip.String()); err != nil {
			return Target{}, err
		}
		if !chosen.IsValid() || (ip.Is4() && !chosen.Is4()) {
			chosen = ip
		}
	}
	return Target{Protocol: protocol, Host: host, IP: chosen.String(), Port: int(port)}, nil
}

func canonicalHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func validTargetHostname(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func channelSelfIPs(ctx context.Context, cfg Config) map[netip.Addr]struct{} {
	ips := make(map[netip.Addr]struct{})
	for _, raw := range cfg.SelfIPs {
		if ip, err := netip.ParseAddr(raw); err == nil {
			ips[ip.Unmap()] = struct{}{}
		}
	}
	if ip, err := netip.ParseAddr(cfg.PublicHost); err == nil {
		ips[ip.Unmap()] = struct{}{}
	} else if host := canonicalHostname(cfg.PublicHost); !cfg.AllowPrivateTargets && validTargetHostname(host) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if addrs, err := cfg.LookupNetIP(ctx, "ip", host+"."); err == nil {
			for _, ip := range addrs {
				ips[ip.Unmap()] = struct{}{}
			}
		}
	}
	if !cfg.AllowPrivateTargets {
		addrs, _ := net.InterfaceAddrs()
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				ips[prefix.Addr().Unmap()] = struct{}{}
			}
		}
	}
	return ips
}

var specialTargetRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func (s *Store) validateChannelIP(raw string) error {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return ErrTargetNetwork
	}
	ip = ip.Unmap()
	if _, self := s.selfIPs[ip]; self {
		return ErrTargetNetwork
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return ErrTargetNetwork
	}
	if s.cfg.AllowPrivateTargets {
		return nil
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return ErrTargetNetwork
	}
	for _, prefix := range specialTargetRanges {
		if prefix.Contains(ip) {
			return ErrTargetNetwork
		}
	}
	return nil
}
