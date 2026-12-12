package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const devConfig = `{
  "production": false,
  "http_addr": "127.0.0.1:8080",
  "public_host": "relay.example.com",
  "cookie_secure": false,
  "db_path": "/tmp/relay.db",
  "port_min": 30000,
  "port_max": 30019,
  "allow_private_targets": true,
  "gost_base_url": "http://127.0.0.1:18080",
  "udp_keepalive": true,
  "udp_idle_ttl": "60s",
  "reconcile_interval": "15s"
}`

func TestDevConfigNormalizes(t *testing.T) {
	cfg, err := Load(writeConfig(t, devConfig))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rt, err := cfg.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if rt.SessionTTL != 12*time.Hour {
		t.Fatalf("session ttl default = %s", rt.SessionTTL)
	}
	if rt.GostTimeout != 10*time.Second {
		t.Fatalf("gost timeout default = %s", rt.GostTimeout)
	}
	if rt.UDPIdleTTL != 60*time.Second || rt.ReconcileInterval != 15*time.Second {
		t.Fatalf("durations = %s / %s", rt.UDPIdleTTL, rt.ReconcileInterval)
	}
	if !rt.AllowPrivateTargets {
		t.Fatal("dev config should allow private targets")
	}
}

func TestProductionRefusesUnsafeSettings(t *testing.T) {
	cases := []struct {
		name     string
		httpAddr string
		secure   bool
		private  bool
		wantErr  string
	}{
		{"public listener", "0.0.0.0:8080", true, false, "loopback"},
		{"insecure cookie", "127.0.0.1:8080", false, false, "cookie_secure"},
		{"private targets", "127.0.0.1:8080", true, true, "private targets"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{
  "production": true,
  "http_addr": %q,
  "public_host": "relay.example.com",
  "cookie_secure": %t,
  "db_path": "/var/lib/relay/relay.db",
  "port_min": 30000,
  "port_max": 30019,
  "allow_private_targets": %t,
  "gost_base_url": "http://127.0.0.1:18080",
  "gost_username": "relay",
  "gost_password": "secret"
}`, tc.httpAddr, tc.secure, tc.private)

			cfg, err := Load(writeConfig(t, body))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if _, err := cfg.Normalize(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want an error mentioning %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestProductionRequiresCredentials(t *testing.T) {
	body := `{
  "production": true,
  "http_addr": "127.0.0.1:8080",
  "public_host": "relay.example.com",
  "cookie_secure": true,
  "db_path": "/var/lib/relay/relay.db",
  "port_min": 30000,
  "port_max": 30019,
  "gost_base_url": "http://127.0.0.1:18080"
}`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := cfg.Normalize(); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("want a credentials error, got %v", err)
	}

	t.Setenv("RELAY_GOST_USERNAME", "relay")
	t.Setenv("RELAY_GOST_PASSWORD", "s3cret")
	cfg, err = Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("load with env: %v", err)
	}
	rt, err := cfg.Normalize()
	if err != nil {
		t.Fatalf("normalize with env credentials: %v", err)
	}
	if rt.GostUsername != "relay" || rt.GostPassword != "s3cret" {
		t.Fatal("environment credentials were not applied")
	}
}

func TestPasswordInFileIsAcceptedAndOverriddenByEnv(t *testing.T) {
	body := strings.Replace(devConfig, `"gost_base_url"`,
		`"gost_username": "file-user", "gost_password": "file-pass", "gost_base_url"`, 1)
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rt, err := cfg.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if rt.GostUsername != "file-user" || rt.GostPassword != "file-pass" {
		t.Fatalf("file credentials = %q/%q", rt.GostUsername, rt.GostPassword)
	}

	t.Setenv("RELAY_GOST_PASSWORD", "env-pass")
	cfg, err = Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rt, err = cfg.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if rt.GostPassword != "env-pass" {
		t.Fatalf("env should win, got %q", rt.GostPassword)
	}
}

func TestGostAPIMustStayOnLoopback(t *testing.T) {
	for _, url := range []string{
		"http://203.0.113.5:18080",
		"http://0.0.0.0:18080",
		"http://user:pass@127.0.0.1:18080",
		"127.0.0.1:18080",
	} {
		body := strings.Replace(devConfig, `"http://127.0.0.1:18080"`, `"`+url+`"`, 1)
		cfg, err := Load(writeConfig(t, body))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("%s was accepted", url)
		}
	}
}

func TestUnknownFieldIsRejected(t *testing.T) {
	body := strings.Replace(devConfig, `"production": false,`, `"production": false, "typo_field": 1,`, 1)
	if _, err := Load(writeConfig(t, body)); err == nil || !strings.Contains(err.Error(), "typo_field") {
		t.Fatalf("want an unknown-field error, got %v", err)
	}
}
