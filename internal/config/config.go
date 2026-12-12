// Package config loads and validates the service configuration.
//
// The file holds everything except the GOST credentials, which may come from
// the environment so they never end up in a file that gets copied around.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Config is the on-disk shape. Durations are strings so the file stays
// readable.
type Config struct {
	Production bool `json:"production"`

	HTTPAddr       string   `json:"http_addr"`
	PublicHost     string   `json:"public_host"`
	CookieSecure   bool     `json:"cookie_secure"`
	TrustedProxies []string `json:"trusted_proxies"`
	SessionTTL     string   `json:"session_ttl"`

	DBPath              string   `json:"db_path"`
	PortMin             int      `json:"port_min"`
	PortMax             int      `json:"port_max"`
	AllowPrivateTargets bool     `json:"allow_private_targets"`
	SelfIPs             []string `json:"self_ips"`

	GostBaseURL string `json:"gost_base_url"`
	GostUser    string `json:"gost_username"`
	GostPass    string `json:"gost_password"`
	GostTimeout string `json:"gost_timeout"`

	ListenHost        string `json:"listen_host"`
	UDPKeepalive      bool   `json:"udp_keepalive"`
	UDPIdleTTL        string `json:"udp_idle_ttl"`
	ReconcileInterval string `json:"reconcile_interval"`
}

// Runtime is the validated, typed configuration.
type Runtime struct {
	Production bool

	HTTPAddr       string
	PublicHost     string
	CookieSecure   bool
	TrustedProxies []string
	SessionTTL     time.Duration

	DBPath              string
	PortMin             int
	PortMax             int
	AllowPrivateTargets bool
	SelfIPs             []string

	GostBaseURL  string
	GostUsername string
	GostPassword string
	GostTimeout  time.Duration

	ListenHost        string
	UDPKeepalive      bool
	UDPIdleTTL        time.Duration
	ReconcileInterval time.Duration
}

// Load reads the JSON file at path and applies environment overrides.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if v := os.Getenv("RELAY_GOST_USERNAME"); v != "" {
		cfg.GostUser = v
	}
	if v := os.Getenv("RELAY_GOST_PASSWORD"); v != "" {
		cfg.GostPass = v
	}
	return &cfg, nil
}

func duration(name, value string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("config: %s: %w", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("config: %s must be positive", name)
	}
	return d, nil
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Normalize validates the configuration and returns the typed runtime form.
func (c *Config) Normalize() (*Runtime, error) {
	rt := &Runtime{
		Production:          c.Production,
		HTTPAddr:            c.HTTPAddr,
		PublicHost:          strings.TrimSpace(c.PublicHost),
		CookieSecure:        c.CookieSecure,
		TrustedProxies:      c.TrustedProxies,
		DBPath:              c.DBPath,
		PortMin:             c.PortMin,
		PortMax:             c.PortMax,
		AllowPrivateTargets: c.AllowPrivateTargets,
		SelfIPs:             c.SelfIPs,
		GostBaseURL:         strings.TrimSpace(c.GostBaseURL),
		GostUsername:        c.GostUser,
		GostPassword:        c.GostPass,
		ListenHost:          c.ListenHost,
		UDPKeepalive:        c.UDPKeepalive,
	}

	if rt.PublicHost == "" {
		return nil, fmt.Errorf("config: public_host is required")
	}
	if rt.DBPath == "" {
		return nil, fmt.Errorf("config: db_path is required")
	}
	if rt.PortMin <= 0 || rt.PortMax < rt.PortMin || rt.PortMax > 65535 {
		return nil, fmt.Errorf("config: unusable port pool %d-%d", rt.PortMin, rt.PortMax)
	}

	httpHost, _, err := net.SplitHostPort(rt.HTTPAddr)
	if err != nil {
		return nil, fmt.Errorf("config: http_addr must be host:port: %w", err)
	}
	if rt.Production && !isLoopbackHost(httpHost) {
		return nil, fmt.Errorf("config: in production http_addr must bind loopback; OpenResty fronts it")
	}

	if rt.GostBaseURL == "" {
		return nil, fmt.Errorf("config: gost_base_url is required")
	}
	gostHost, err := hostOfURL(rt.GostBaseURL)
	if err != nil {
		return nil, fmt.Errorf("config: gost_base_url: %w", err)
	}
	if !isLoopbackHost(gostHost) {
		return nil, fmt.Errorf("config: the GOST management API must stay on loopback, got %q", gostHost)
	}

	var err2 error
	if rt.SessionTTL, err2 = duration("session_ttl", c.SessionTTL, 12*time.Hour); err2 != nil {
		return nil, err2
	}
	if rt.GostTimeout, err2 = duration("gost_timeout", c.GostTimeout, 10*time.Second); err2 != nil {
		return nil, err2
	}
	if rt.UDPIdleTTL, err2 = duration("udp_idle_ttl", c.UDPIdleTTL, 60*time.Second); err2 != nil {
		return nil, err2
	}
	if rt.ReconcileInterval, err2 = duration("reconcile_interval", c.ReconcileInterval, 15*time.Second); err2 != nil {
		return nil, err2
	}

	for _, p := range rt.TrustedProxies {
		if _, _, err := net.ParseCIDR(p); err != nil {
			if net.ParseIP(p) == nil {
				return nil, fmt.Errorf("config: trusted_proxies entry %q is neither an IP nor a CIDR", p)
			}
		}
	}
	for _, ip := range rt.SelfIPs {
		if net.ParseIP(ip) == nil {
			return nil, fmt.Errorf("config: self_ips entry %q is not an IP", ip)
		}
	}

	if rt.Production {
		// Production must never run without credentials, with an insecure
		// cookie or with loopback targets allowed.
		if rt.GostUsername == "" || rt.GostPassword == "" {
			return nil, fmt.Errorf("config: production requires GOST credentials (RELAY_GOST_USERNAME / RELAY_GOST_PASSWORD)")
		}
		if !rt.CookieSecure {
			return nil, fmt.Errorf("config: production requires cookie_secure = true")
		}
		if rt.AllowPrivateTargets {
			return nil, fmt.Errorf("config: production must not allow private targets")
		}
	}

	return rt, nil
}

func hostOfURL(raw string) (string, error) {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme := rest[:i]
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("unsupported scheme %q", scheme)
		}
		rest = rest[i+3:]
	} else {
		return "", fmt.Errorf("missing scheme")
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		return "", fmt.Errorf("credentials must not be embedded in the URL")
	}
	host, _, err := net.SplitHostPort(rest)
	if err != nil {
		// No port: the whole thing is the host.
		return rest, nil
	}
	return host, nil
}
