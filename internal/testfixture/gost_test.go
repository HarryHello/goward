package testfixture_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"goward/internal/testfixture"
)

var testHTTPClient = &http.Client{Timeout: ioTimeout}

func loopbackAddr(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func tcpService(name string, entryPort int, target string) map[string]any {
	return map[string]any{
		"name":     name,
		"addr":     loopbackAddr(entryPort),
		"handler":  map[string]any{"type": "tcp"},
		"listener": map[string]any{"type": "tcp"},
		"forwarder": map[string]any{
			"nodes": []map[string]any{{"addr": target}},
		},
	}
}

func udpService(name string, entryPort int, target string) map[string]any {
	return map[string]any{
		"name":    name,
		"addr":    loopbackAddr(entryPort),
		"handler": map[string]any{"type": "udp"},
		"listener": map[string]any{
			"type":     "udp",
			"metadata": map[string]any{"keepAlive": true, "ttl": "60s"},
		},
		"forwarder": map[string]any{
			"nodes": []map[string]any{{"addr": target}},
		},
	}
}

// gostCall sends an authenticated request to the management API and returns
// the status code and the raw body.
func gostCall(t *testing.T, g *testfixture.Gost, method, path string, payload any) (int, []byte) {
	t.Helper()

	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal %s %s: %v", method, path, err)
		}
		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, g.BaseURL()+path, body)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.SetBasicAuth(g.Username(), g.Password())
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp.StatusCode, raw
}

// unauthStatus sends a request without credentials and returns the status.
func unauthStatus(t *testing.T, url string) int {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", url, err)
	}
	resp, err := testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func createService(t *testing.T, g *testfixture.Gost, payload map[string]any) {
	t.Helper()

	status, body := gostCall(t, g, http.MethodPost, "/config/services", payload)
	if status != http.StatusOK {
		t.Fatalf("POST /config/services = HTTP %d: %s", status, body)
	}
}

// errorCode extracts the GOST business error code from a response body.
func errorCode(body []byte) int {
	var env struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0
	}
	return env.Code
}

// hasNullData reports whether a response carries a null "data" field, which is
// how GOST answers for a service that does not exist.
func hasNullData(body []byte) bool {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return false
	}
	data := bytes.TrimSpace(env.Data)
	return len(data) == 0 || bytes.Equal(data, []byte("null"))
}

func assertConfigHasNoServices(t *testing.T, path string) {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, key := range []string{"services", "chains", "authers", "resolvers", "hosts", "observers"} {
		if _, ok := cfg[key]; ok {
			t.Errorf("GOST config holds a %q section; a fixture must start GOST without services", key)
		}
	}
	for _, key := range []string{"api", "log"} {
		if _, ok := cfg[key]; !ok {
			t.Errorf("GOST config has no %q section", key)
		}
	}
}

func TestGostForwardsTCPAndRestartDropsAPIServices(t *testing.T) {
	testfixture.RequireGost(t)

	echo := testfixture.StartTCPEcho(t)
	g := testfixture.StartGost(t, testfixture.GostOptions{})

	if !g.Alive() {
		t.Fatal("GOST is not alive after StartGost")
	}
	if g.BaseURL() != "http://"+g.APIAddr() {
		t.Errorf("BaseURL %q does not match APIAddr %q", g.BaseURL(), g.APIAddr())
	}

	host, portText, err := net.SplitHostPort(g.APIAddr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", g.APIAddr(), err)
	}
	if host != "127.0.0.1" {
		t.Errorf("management API listens on %s, want 127.0.0.1", host)
	}
	apiPort, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse API port %q: %v", portText, err)
	}
	if apiPort >= 30000 && apiPort <= 30019 {
		t.Fatalf("management API port %d is inside the production pool", apiPort)
	}
	if len(g.Password()) < 32 || g.Username() == "" || g.Password() == g.Username() {
		t.Errorf("weak credentials: username %q, password length %d", g.Username(), len(g.Password()))
	}
	assertConfigHasNoServices(t, g.ConfigPath())

	// The API is authenticated and starts with no services.
	if status := unauthStatus(t, g.BaseURL()+"/config/services"); status != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET /config/services = HTTP %d, want 401", status)
	}
	status, body := gostCall(t, g, http.MethodGet, "/config/services", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /config/services = HTTP %d: %s", status, body)
	}
	if bytes.Contains(body, []byte("relay-1")) {
		t.Fatalf("a fresh GOST already lists relay-1: %s", body)
	}

	entry := testfixture.FreePort(t)
	createService(t, g, tcpService("relay-1", entry, echo.Addr()))

	conn := dialTCPEventually(t, loopbackAddr(entry))
	defer func() { _ = conn.Close() }()
	tcpRoundTrip(t, conn, []byte("through gost"))
	tcpRoundTrip(t, conn, bytes.Repeat([]byte{0x5A}, 2048))
	if echo.TotalConns() == 0 {
		t.Fatal("GOST never connected to the echo server")
	}

	// Services created through the API do not survive a restart.
	g.Restart()
	if !g.Alive() {
		t.Fatal("GOST is not alive after Restart")
	}

	status, body = gostCall(t, g, http.MethodGet, "/config/services/relay-1", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /config/services/relay-1 after Restart = HTTP %d: %s", status, body)
	}
	if !hasNullData(body) {
		t.Fatalf("relay-1 survived Restart: %s", body)
	}
	status, body = gostCall(t, g, http.MethodGet, "/config/services", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /config/services after Restart = HTTP %d: %s", status, body)
	}
	if bytes.Contains(body, []byte("relay-1")) {
		t.Fatalf("relay-1 is still listed after Restart: %s", body)
	}

	// The entry port was released, so the same port can be reused.
	createService(t, g, tcpService("relay-1", entry, echo.Addr()))
	reused := dialTCPEventually(t, loopbackAddr(entry))
	defer func() { _ = reused.Close() }()
	tcpRoundTrip(t, reused, []byte("reused port"))
}

func TestGostForwardsUDP(t *testing.T) {
	testfixture.RequireGost(t)

	echo := testfixture.StartUDPEcho(t)
	g := testfixture.StartGost(t, testfixture.GostOptions{})

	entry := testfixture.FreePort(t)
	createService(t, g, udpService("relay-udp", entry, echo.Addr()))

	conn := dialUDP(t, loopbackAddr(entry))
	defer func() { _ = conn.Close() }()

	const datagrams = 3
	for i := 0; i < datagrams; i++ {
		udpRoundTripRetry(t, conn, []byte("udp-"+strconv.Itoa(i)), 5)
	}
	waitFor(t, "all datagrams echoed", func() bool { return echo.Packets() >= datagrams })
}

func TestGostStopIsIdempotentAndRestartRecovers(t *testing.T) {
	testfixture.RequireGost(t)

	g := testfixture.StartGost(t, testfixture.GostOptions{})
	if !g.Alive() {
		t.Fatal("GOST is not alive after StartGost")
	}

	g.Stop()
	if g.Alive() {
		t.Fatal("GOST is alive after Stop")
	}
	if conn, err := net.DialTimeout("tcp4", g.APIAddr(), 500*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("management API %s still accepts connections after Stop", g.APIAddr())
	}

	g.Stop()
	if g.Alive() {
		t.Fatal("GOST is alive after a second Stop")
	}

	g.Restart()
	if !g.Alive() {
		t.Fatal("GOST is not alive after Restart from a stopped state")
	}
	status, body := gostCall(t, g, http.MethodGet, "/config/services", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /config/services after Restart = HTTP %d: %s", status, body)
	}
}

func TestGostBindConflictIsReported(t *testing.T) {
	testfixture.RequireGost(t)

	echo := testfixture.StartTCPEcho(t)
	g := testfixture.StartGost(t, testfixture.GostOptions{})

	entry := testfixture.FreePort(t)
	createService(t, g, tcpService("relay-1", entry, echo.Addr()))

	status, body := gostCall(t, g, http.MethodPost, "/config/services", tcpService("relay-2", entry, echo.Addr()))
	if status != http.StatusInternalServerError {
		t.Fatalf("second service on port %d = HTTP %d, want 500: %s", entry, status, body)
	}
	if code := errorCode(body); code != 40003 {
		t.Errorf("bind conflict code = %d, want 40003: %s", code, body)
	}
}

func TestGostDeleteMissingServiceReports40004(t *testing.T) {
	testfixture.RequireGost(t)

	g := testfixture.StartGost(t, testfixture.GostOptions{})

	status, body := gostCall(t, g, http.MethodDelete, "/config/services/relay-missing", nil)
	if status != http.StatusBadRequest {
		t.Fatalf("DELETE missing service = HTTP %d, want 400: %s", status, body)
	}
	if code := errorCode(body); code != 40004 {
		t.Errorf("delete missing code = %d, want 40004: %s", code, body)
	}
}
