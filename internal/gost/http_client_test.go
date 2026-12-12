package gost

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testUser = "probe"
	testPass = "probe-secret"
)

// requestRecord is one request a stub received.
type requestRecord struct {
	method      string
	path        string
	body        string
	contentType string
	username    string
	password    string
	hasAuth     bool
}

// stub is a GOST management API double: it answers every request with one
// canned response and records what it received.
type stub struct {
	t      *testing.T
	mu     sync.Mutex
	got    []requestRecord
	client *HTTPClient
}

func newStub(t *testing.T, status int, body string) *stub {
	t.Helper()

	s := &stub{t: t}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		rec := requestRecord{
			method:      r.Method,
			path:        r.URL.Path,
			body:        string(payload),
			contentType: r.Header.Get("Content-Type"),
		}
		rec.username, rec.password, rec.hasAuth = r.BasicAuth()

		s.mu.Lock()
		s.got = append(s.got, rec)
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)

	s.client = newClient(t, srv.URL, 2*time.Second)
	return s
}

func newClient(t *testing.T, baseURL string, timeout time.Duration) *HTTPClient {
	t.Helper()

	client, err := NewHTTPClient(HTTPConfig{
		BaseURL:  baseURL,
		Username: testUser,
		Password: testPass,
		Timeout:  timeout,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	return client
}

func (s *stub) requests() []requestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]requestRecord(nil), s.got...)
}

// only returns the single request the stub received.
func (s *stub) only(t *testing.T) requestRecord {
	t.Helper()

	reqs := s.requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests, want exactly 1", len(reqs))
	}
	return reqs[0]
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.got)
}

// assertErr requires err to match want and, unless want is ErrNotFound, never to
// be mistaken for ErrNotFound: releasing a port on a guess is the failure this
// package exists to prevent.
func assertErr(t *testing.T, err, want error) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
	if want != ErrNotFound && errors.Is(err, ErrNotFound) {
		t.Fatalf("error must not be ErrNotFound: %v", err)
	}
}

func tcpSpec() ServiceSpec {
	return ServiceSpec{
		Name:     "relay-7",
		Listen:   "0.0.0.0:30001",
		Protocol: ProtocolTCP,
		Target:   "203.0.113.10:25565",
	}
}

func udpSpec() ServiceSpec {
	return ServiceSpec{
		Name:         "relay-8",
		Listen:       ":30002",
		Protocol:     ProtocolUDP,
		Target:       "198.51.100.7:19132",
		UDPKeepalive: true,
		UDPIdleTTL:   60 * time.Second,
	}
}

func TestCreateServiceSendsExactTCPBody(t *testing.T) {
	s := newStub(t, http.StatusOK, `{"msg":"OK"}`)

	if err := s.client.CreateService(context.Background(), tcpSpec()); err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	rec := s.only(t)
	if rec.method != http.MethodPost {
		t.Errorf("method = %s, want POST", rec.method)
	}
	if rec.path != "/config/services" {
		t.Errorf("path = %s, want /config/services (no /api prefix)", rec.path)
	}
	if rec.contentType != "application/json" {
		t.Errorf("content type = %q, want application/json", rec.contentType)
	}
	if !rec.hasAuth || rec.username != testUser || rec.password != testPass {
		t.Errorf("basic auth = (%q, %q, %v), want the configured credentials", rec.username, rec.password, rec.hasAuth)
	}

	const want = `{"name":"relay-7","addr":"0.0.0.0:30001","handler":{"type":"tcp"},"listener":{"type":"tcp"},"forwarder":{"nodes":[{"addr":"203.0.113.10:25565"}]}}`
	if rec.body != want {
		t.Errorf("request body\n got: %s\nwant: %s", rec.body, want)
	}
}

func TestCreateServiceSendsUDPKeepaliveMetadata(t *testing.T) {
	s := newStub(t, http.StatusOK, `{"msg":"OK"}`)

	if err := s.client.CreateService(context.Background(), udpSpec()); err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	const want = `{"name":"relay-8","addr":":30002","handler":{"type":"udp"},"listener":{"type":"udp","metadata":{"keepAlive":true,"ttl":"60s"}},"forwarder":{"nodes":[{"addr":"198.51.100.7:19132"}]}}`
	if got := s.only(t).body; got != want {
		t.Errorf("request body\n got: %s\nwant: %s", got, want)
	}
}

func TestCreateServiceUDPListenerMetadataVariants(t *testing.T) {
	cases := []struct {
		name      string
		keepalive bool
		ttl       time.Duration
		want      map[string]any
	}{
		{"keepalive and ttl", true, 60 * time.Second, map[string]any{"keepAlive": true, "ttl": "60s"}},
		{"ttl only", false, 90 * time.Second, map[string]any{"ttl": "90s"}},
		{"keepalive only", true, 0, map[string]any{"keepAlive": true}},
		{"sub-second ttl", false, 1500 * time.Millisecond, map[string]any{"ttl": "1.5s"}},
		{"neither", false, 0, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStub(t, http.StatusOK, `{"msg":"OK"}`)
			spec := udpSpec()
			spec.UDPKeepalive = tc.keepalive
			spec.UDPIdleTTL = tc.ttl

			if err := s.client.CreateService(context.Background(), spec); err != nil {
				t.Fatalf("CreateService: %v", err)
			}

			var body struct {
				Listener struct {
					Type     string         `json:"type"`
					Metadata map[string]any `json:"metadata"`
				} `json:"listener"`
			}
			if err := json.Unmarshal([]byte(s.only(t).body), &body); err != nil {
				t.Fatalf("decode request body: %v", err)
			}
			if body.Listener.Type != "udp" {
				t.Errorf("listener type = %q, want udp", body.Listener.Type)
			}
			if len(body.Listener.Metadata) != len(tc.want) {
				t.Fatalf("metadata = %v, want %v", body.Listener.Metadata, tc.want)
			}
			for key, want := range tc.want {
				if got := body.Listener.Metadata[key]; got != want {
					t.Errorf("metadata[%q] = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestCreateServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"duplicate name", http.StatusBadRequest, `{"code":40002,"msg":"service relay-7 already exists"}`, ErrConflict},
		{"bind failure at 500", http.StatusInternalServerError, `{"code":40003,"msg":"create service relay-7 failed: listen tcp :30001: bind: address already in use"}`, ErrBind},
		{"create failure at 409", http.StatusConflict, `{"code":40003,"msg":"object creation failed"}`, ErrBind},
		{"invalid request", http.StatusBadRequest, `{"code":40001,"msg":"service name is required"}`, ErrInvalid},
		{"unknown business code", http.StatusBadRequest, `{"code":40005,"msg":"save config failed"}`, ErrUnavailable},
		{"route 404", http.StatusNotFound, "404 page not found", ErrUnavailable},
		{"unauthorized", http.StatusUnauthorized, "", ErrUnauthorized},
		{"forbidden", http.StatusForbidden, "", ErrUnauthorized},
		{"unparseable body", http.StatusInternalServerError, "<html>boom</html>", ErrUnavailable},
		{"empty body", http.StatusBadGateway, "", ErrUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStub(t, tc.status, tc.body)
			err := s.client.CreateService(context.Background(), tcpSpec())
			assertErr(t, err, tc.want)
			if got := s.count(); got != 1 {
				t.Errorf("made %d requests, want 1 (the client must not retry)", got)
			}
		})
	}
}

func TestDeleteService(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"success", http.StatusOK, `{"msg":"OK"}`, nil},
		{"missing service", http.StatusBadRequest, `{"code":40004,"msg":"service relay-7 not found"}`, ErrNotFound},
		{"other 400", http.StatusBadRequest, `{"code":40001,"msg":"object invalid"}`, ErrInvalid},
		{"40004 behind another status is not proof", http.StatusNotFound, `{"code":40004,"msg":"service relay-7 not found"}`, ErrUnavailable},
		{"route 404", http.StatusNotFound, "404 page not found", ErrUnavailable},
		{"empty 500", http.StatusInternalServerError, "", ErrUnavailable},
		{"unauthorized", http.StatusUnauthorized, "", ErrUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStub(t, tc.status, tc.body)

			err := s.client.DeleteService(context.Background(), "relay-7")
			if tc.want == nil {
				if err != nil {
					t.Fatalf("DeleteService: %v", err)
				}
			} else {
				assertErr(t, err, tc.want)
			}

			rec := s.only(t)
			if rec.method != http.MethodDelete {
				t.Errorf("method = %s, want DELETE", rec.method)
			}
			if rec.path != "/config/services/relay-7" {
				t.Errorf("path = %s, want /config/services/relay-7", rec.path)
			}
		})
	}
}

func TestGetService(t *testing.T) {
	t.Run("missing service is nil without error", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":null}`)

		state, err := s.client.GetService(context.Background(), "relay-7")
		if err != nil {
			t.Fatalf("GetService: %v", err)
		}
		if state != nil {
			t.Fatalf("state = %+v, want nil", state)
		}
	})

	t.Run("ready and listening", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"name":"relay-7","addr":":30001","handler":{"type":"tcp"},"listener":{"type":"tcp"},"forwarder":{"nodes":[{"addr":"203.0.113.10:25565"}]},"status":{"createTime":1765531200,"state":"ready","events":[{"time":1765531200,"msg":"service relay-7 is listening on [::]:30001"}]}}}`)

		state, err := s.client.GetService(context.Background(), "relay-7")
		if err != nil {
			t.Fatalf("GetService: %v", err)
		}
		if state == nil {
			t.Fatal("state = nil, want a service")
		}
		if state.Name != "relay-7" || state.Addr != ":30001" || state.Protocol != ProtocolTCP {
			t.Errorf("state = %+v, want relay-7 / :30001 / tcp", state)
		}
		if state.State != "ready" {
			t.Errorf("state.State = %q, want ready", state.State)
		}
		if !state.Listening {
			t.Error("Listening = false, want true for ready plus a listening event")
		}
		if !strings.Contains(state.LastEvent, "is listening on") {
			t.Errorf("LastEvent = %q, want the listening message", state.LastEvent)
		}

		if got := s.only(t).path; got != "/config/services/relay-7" {
			t.Errorf("path = %s, want /config/services/relay-7", got)
		}
	})

	t.Run("ready without a listening event is not listening", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"name":"relay-7","addr":":30001","handler":{"type":"tcp"},"listener":{"type":"tcp"},"status":{"state":"ready","events":[]}}}`)

		state, err := s.client.GetService(context.Background(), "relay-7")
		if err != nil {
			t.Fatalf("GetService: %v", err)
		}
		if state.Listening {
			t.Error("Listening = true without a listening event")
		}
	})

	t.Run("listening event without ready state is not listening", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"name":"relay-7","addr":":30001","handler":{"type":"tcp"},"listener":{"type":"tcp"},"status":{"state":"running","events":[{"msg":"service relay-7 is listening on [::]:30001"}]}}}`)

		state, err := s.client.GetService(context.Background(), "relay-7")
		if err != nil {
			t.Fatalf("GetService: %v", err)
		}
		if state.Listening {
			t.Error("Listening = true without the ready state")
		}
	})

	t.Run("unparseable body is unavailable", func(t *testing.T) {
		s := newStub(t, http.StatusOK, "not json")

		_, err := s.client.GetService(context.Background(), "relay-7")
		assertErr(t, err, ErrUnavailable)
	})
}

func TestListServices(t *testing.T) {
	t.Run("null list is empty", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"count":0,"list":null}}`)

		states, err := s.client.ListServices(context.Background())
		if err != nil {
			t.Fatalf("ListServices: %v", err)
		}
		if len(states) != 0 {
			t.Fatalf("got %d services, want 0", len(states))
		}
	})

	t.Run("includes foreign names", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"count":3,"list":[
			{"name":"relay-1","addr":":30001","handler":{"type":"tcp"},"listener":{"type":"tcp"},"status":{"state":"ready","events":[{"msg":"service relay-1 is listening on [::]:30001"}]}},
			{"name":"relay-2","addr":":30002","handler":{"type":"udp"},"listener":{"type":"udp"},"status":{"state":"ready","events":[]}},
			{"name":"someone-elses","addr":":18081","handler":{"type":"tcp"},"listener":{"type":"tcp"},"status":{"state":"running","events":[]}}
		]}}`)

		states, err := s.client.ListServices(context.Background())
		if err != nil {
			t.Fatalf("ListServices: %v", err)
		}
		if len(states) != 3 {
			t.Fatalf("got %d services, want 3", len(states))
		}

		byName := make(map[string]ServiceState, len(states))
		for _, state := range states {
			byName[state.Name] = state
		}
		if !byName["relay-1"].Listening {
			t.Error("relay-1 should be listening")
		}
		if byName["relay-2"].Listening {
			t.Error("relay-2 is ready without a listening event and must not be listening")
		}
		if byName["relay-2"].Protocol != ProtocolUDP {
			t.Errorf("relay-2 protocol = %q, want udp", byName["relay-2"].Protocol)
		}
		if OwnsName("someone-elses") {
			t.Error("the fake foreign service must stay outside the namespace")
		}
	})

	t.Run("unparseable body is unavailable", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":`)

		_, err := s.client.ListServices(context.Background())
		assertErr(t, err, ErrUnavailable)
	})
}

func TestPing(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		s := newStub(t, http.StatusOK, `{"data":{"count":0,"list":null}}`)
		if err := s.client.Ping(context.Background()); err != nil {
			t.Fatalf("Ping: %v", err)
		}
	})

	t.Run("unauthorized", func(t *testing.T) {
		s := newStub(t, http.StatusUnauthorized, "")
		assertErr(t, s.client.Ping(context.Background()), ErrUnauthorized)
	})

	t.Run("unavailable", func(t *testing.T) {
		s := newStub(t, http.StatusServiceUnavailable, "api is not running")
		assertErr(t, s.client.Ping(context.Background()), ErrUnavailable)
	})
}

func TestValidationRejectsBeforeAnyRequest(t *testing.T) {
	cases := []struct {
		name string
		call func(context.Context, *HTTPClient) error
	}{
		{"hostname target", func(ctx context.Context, c *HTTPClient) error {
			spec := tcpSpec()
			spec.Target = "mc.example.com:25565"
			return c.CreateService(ctx, spec)
		}},
		{"empty listen port", func(ctx context.Context, c *HTTPClient) error {
			spec := tcpSpec()
			spec.Listen = "30001"
			return c.CreateService(ctx, spec)
		}},
		{"unknown protocol", func(ctx context.Context, c *HTTPClient) error {
			spec := tcpSpec()
			spec.Protocol = "icmp"
			return c.CreateService(ctx, spec)
		}},
		{"create outside the namespace", func(ctx context.Context, c *HTTPClient) error {
			spec := tcpSpec()
			spec.Name = "my-service"
			return c.CreateService(ctx, spec)
		}},
		{"delete outside the namespace", func(ctx context.Context, c *HTTPClient) error {
			return c.DeleteService(ctx, "my-service")
		}},
		{"get outside the namespace", func(ctx context.Context, c *HTTPClient) error {
			_, err := c.GetService(ctx, "my-service")
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStub(t, http.StatusOK, `{"msg":"OK"}`)

			assertErr(t, tc.call(context.Background(), s.client), ErrInvalid)
			if got := s.count(); got != 0 {
				t.Errorf("made %d requests, want 0: GOST would accept these bad specs", got)
			}
		})
	}
}

func TestTimeoutIsUnavailableAndBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, `{"data":{"count":0,"list":null}}`)
	}))
	defer srv.Close()

	client := newClient(t, srv.URL, 50*time.Millisecond)

	started := time.Now()
	err := client.Ping(context.Background())
	assertErr(t, err, ErrUnavailable)
	if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
		t.Errorf("Ping took %v, want the configured timeout to bound it", elapsed)
	}
}

func TestCancelledContextIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()

	client := newClient(t, srv.URL, 2*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	assertErr(t, client.Ping(ctx), ErrUnavailable)
}

func TestConnectionRefusedIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close()

	client := newClient(t, addr, time.Second)

	_, err := client.ListServices(context.Background())
	assertErr(t, err, ErrUnavailable)
	assertErr(t, client.DeleteService(context.Background(), "relay-7"), ErrUnavailable)
}

func TestClientDoesNotLeakCredentials(t *testing.T) {
	s := newStub(t, http.StatusUnauthorized, "")

	err := s.client.Ping(context.Background())
	assertErr(t, err, ErrUnauthorized)
	if strings.Contains(err.Error(), testPass) {
		t.Errorf("error message leaks the password: %v", err)
	}
}

func TestNewHTTPClient(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		wantErr bool
	}{
		{"empty", "", true},
		{"missing scheme", "127.0.0.1:18080", true},
		{"wrong scheme", "ftp://127.0.0.1:18080", true},
		{"credentials in URL", "http://probe:probe-secret@127.0.0.1:18080", true},
		{"query in URL", "http://127.0.0.1:18080?x=1", true},
		{"plain http", "http://127.0.0.1:18080", false},
		{"trailing slash", "http://127.0.0.1:18080/", false},
		{"path prefix", "http://127.0.0.1:18080/gost/", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHTTPClient(HTTPConfig{BaseURL: tc.baseURL})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewHTTPClient(%q) = nil error, want an error", tc.baseURL)
				}
				assertErr(t, err, ErrInvalid)
				return
			}
			if err != nil {
				t.Fatalf("NewHTTPClient(%q): %v", tc.baseURL, err)
			}
		})
	}
}

func TestNewHTTPClientTimeouts(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		client, err := NewHTTPClient(HTTPConfig{BaseURL: "http://127.0.0.1:18080"})
		if err != nil {
			t.Fatalf("NewHTTPClient: %v", err)
		}
		if client.http.Timeout != DefaultTimeout {
			t.Errorf("timeout = %v, want the default %v", client.http.Timeout, DefaultTimeout)
		}
	})

	t.Run("explicit", func(t *testing.T) {
		client, err := NewHTTPClient(HTTPConfig{BaseURL: "http://127.0.0.1:18080", Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("NewHTTPClient: %v", err)
		}
		if client.http.Timeout != 3*time.Second {
			t.Errorf("timeout = %v, want 3s", client.http.Timeout)
		}
	})
}

func TestBaseURLWithTrailingSlashAndPrefix(t *testing.T) {
	s := newStub(t, http.StatusOK, `{"data":{"count":0,"list":null}}`)

	client := newClient(t, s.client.baseURL+"/gost/", time.Second)
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	if got := s.only(t).path; got != "/gost/config/services" {
		t.Errorf("path = %s, want /gost/config/services", got)
	}
}
