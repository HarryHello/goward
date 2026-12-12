package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestChannelPinsDNSAndRejectsNonPublicAnswers(t *testing.T) {
	ctx := context.Background()
	var answers = map[string][]netip.Addr{
		"relay.example.":  {netip.MustParseAddr("8.8.8.8")},
		"target.example.": {netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("1.1.1.1")},
		"mixed.example.":  {netip.MustParseAddr("1.0.0.1"), netip.MustParseAddr("::ffff:127.0.0.1")},
		"alias.example.":  {netip.MustParseAddr("8.8.8.8")},
	}
	s := newStore(t, Config{
		PublicHost: "relay.example",
		LookupNetIP: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			return answers[host], nil
		},
	})
	admin, err := s.BootstrapAdmin(ctx, "admin", "test-password")
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{UserID: admin.ID, Name: admin.Username}
	for _, addr := range []string{
		"mixed.example:80", "alias.example:443", "169.254.169.254:80",
		"100.64.0.1:443", "[64:ff9b::a00:1]:443", "[::ffff:192.168.1.1]:443",
	} {
		if _, err := s.CreateChannel(ctx, actor, NewChannel{Destination: addr, Protocol: "tcp"}); !errors.Is(err, ErrTargetNetwork) {
			t.Errorf("destination %s: got %v, want ErrTargetNetwork", addr, err)
		}
	}
	rule, err := s.CreateChannel(ctx, actor, NewChannel{Destination: "Target.Example.:443", Protocol: "tcp", Start: true})
	if err != nil {
		t.Fatal(err)
	}
	answers["target.example."] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	specs, err := s.ListRulesForConvergence(ctx)
	if err != nil || len(specs) != 1 || specs[0].RuleID != rule.ID || !specs[0].Authorized || specs[0].TargetAddr != "1.1.1.1:443" {
		t.Fatalf("convergence must use the persisted public IP: %+v, %v", specs, err)
	}
	view, err := s.GetRuleView(ctx, actor, rule.ID)
	if err != nil || view.Destination != "target.example:443" {
		t.Fatalf("expected the user's hostname in the view: %+v, %v", view, err)
	}
}

func TestMigrateLegacyRuleAndPersistPortRange(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, schema+`
		PRAGMA user_version = 1;
		INSERT INTO users (id, username, password_hash, role, max_enabled, max_saved, created_at, updated_at)
		    VALUES (1, 'old-admin', 'test', 'admin', 2, 4, 1, 1);
		INSERT INTO targets (id, name, protocol, ip, port, created_at, updated_at)
		    VALUES (1, 'old target', 'udp', '1.1.1.1', 1234, 1, 1);
		INSERT INTO target_grants (user_id, target_id, created_at) VALUES (1, 1, 1);
		INSERT INTO rules (id, user_id, target_id, name, public_port, desired_state, actual_state, created_at, updated_at)
		    VALUES (1, 1, 1, 'old rule', 32000, 'enabled', 'listening', 1, 1);
	`)
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}

	actor := Actor{UserID: 1, Name: "old-admin"}
	cfg := Config{PortMin: 32000, PortMax: 32010}
	s, err := Open(ctx, path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			_ = s.Close()
		}
	}()
	if ports, err := s.PortRange(ctx, actor); err != nil || ports != (PortRange{Min: 32000, Max: 32010}) {
		t.Fatalf("config should initialize the port range: %+v, %v", ports, err)
	}
	if err := s.SetPortRange(ctx, actor, PortRange{Min: 34000, Max: 34001}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	specs, err := s.ListRulesForConvergence(ctx)
	if err != nil || len(specs) != 1 || !specs[0].Authorized || specs[0].PublicPort != 32000 ||
		specs[0].Protocol != "udp" || specs[0].TargetAddr != "1.1.1.1:1234" {
		t.Fatalf("upgrade changed old rule behavior: %+v, %v", specs, err)
	}
	rule, err := s.CreateChannel(ctx, actor, NewChannel{Destination: "1.0.0.1:443", Protocol: "tcp"})
	if err != nil || rule.PublicPort != 34000 {
		t.Fatalf("new rule didn't use the persisted range: %+v, %v", rule, err)
	}
}
