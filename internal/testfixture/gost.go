package testfixture

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	// gostReadyTimeout bounds how long StartGost and Restart wait for the
	// management API to answer an authenticated request.
	gostReadyTimeout = 15 * time.Second
	// gostPollInterval is the delay between readiness probes.
	gostPollInterval = 20 * time.Millisecond
	// gostStopGrace is how long Stop waits for a graceful shutdown.
	gostStopGrace = 3 * time.Second
	// gostKillGrace is how long Stop waits after SIGKILL.
	gostKillGrace = 2 * time.Second
	// gostForceTimeout bounds the whole broken-pipe phase of Stop.
	gostForceTimeout = 6 * time.Second
	// gostForceAttempts is how often Stop makes GOST write a log line.
	gostForceAttempts = 3
	// gostPortFreeTimeout bounds how long start waits for the management API
	// port to be bindable again after a previous process held it.
	gostPortFreeTimeout = 3 * time.Second
	// gostLogTail is how much of the GOST log is quoted when a test fails.
	gostLogTail = 4096
	// gostDefaultLogLevel is used when GostOptions.LogLevel is empty.
	gostDefaultLogLevel = "info"
)

// gostNudgeClient talks to a GOST that is about to be killed, so it must not
// wait long for an answer that will never come.
var gostNudgeClient = &http.Client{Timeout: time.Second}

// GostOptions configures StartGost.
type GostOptions struct {
	// BinPath is the GOST binary to run. When empty, $GOST_BIN is used, then
	// <repo>/.tools/gost/gost. See GostBinPath.
	BinPath string
	// LogLevel is the GOST log level (debug, info, warn, error, fatal).
	// Empty means info.
	LogLevel string
}

// Gost is a running GOST process started from a configuration that holds only
// the management API and logging, with no services.
//
// GOST v3 keeps services created through the API in memory only and never
// writes them back to the configuration file, so they are gone after Restart.
type Gost struct {
	t testing.TB

	bin      string
	cfgPath  string
	logPath  string
	apiAddr  string
	username string
	password string

	client *http.Client

	mu      sync.Mutex
	cmd     *exec.Cmd
	exited  chan struct{}
	logPipe *os.File
	exitErr error
	stopErr error

	alive atomic.Bool
}

// gostConfig is everything the fixture writes to the GOST configuration file.
type gostConfig struct {
	API gostAPIConfig `json:"api"`
	Log gostLogConfig `json:"log"`
}

type gostAPIConfig struct {
	Addr string         `json:"addr"`
	Auth gostAuthConfig `json:"auth"`
}

type gostAuthConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type gostLogConfig struct {
	Level string `json:"level"`
}

// StartGost starts a GOST process whose management API listens on 127.0.0.1
// with a random basic-auth credential, and waits until an authenticated
// GET /config/services answers HTTP 200. It fails the test when the binary is
// missing or the API never becomes ready.
//
// The process is stopped when the test finishes.
func StartGost(t testing.TB, opts GostOptions) *Gost {
	t.Helper()

	bin := GostBinPath(opts.BinPath)
	if !isExecutableFile(bin) {
		t.Fatalf("testfixture: GOST binary %q is missing or not executable; set GostOptions.BinPath or $GOST_BIN, or place the binary at <repo>/.tools/gost/gost", bin)
	}

	port := FreePort(t)
	if reserved(port) {
		t.Fatalf("testfixture: refusing to bind production pool port %d", port)
	}

	dir := t.TempDir()
	g := &Gost{
		t:        t,
		bin:      bin,
		cfgPath:  filepath.Join(dir, "gost.json"),
		logPath:  filepath.Join(dir, "gost.log"),
		apiAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		username: "goward-" + randomToken(t, 9),
		password: randomToken(t, 32),
		client:   &http.Client{Timeout: 5 * time.Second},
	}
	g.writeConfig(opts.LogLevel)

	t.Cleanup(func() {
		g.Stop()
		if g.Alive() {
			t.Errorf("testfixture: GOST %s survived Stop and still runs on %s", g.bin, g.apiAddr)
		}
	})
	g.start()
	return g
}

// BaseURL returns the management API root, for example http://127.0.0.1:41234.
func (g *Gost) BaseURL() string { return "http://" + g.apiAddr }

// APIAddr returns the host:port the management API listens on.
func (g *Gost) APIAddr() string { return g.apiAddr }

// Username returns the basic-auth user of the management API.
func (g *Gost) Username() string { return g.username }

// Password returns the basic-auth password of the management API.
func (g *Gost) Password() string { return g.password }

// ConfigPath returns the configuration file this GOST runs with. It never
// changes, including across Restart.
func (g *Gost) ConfigPath() string { return g.cfgPath }

// LogPath returns the file that collects the GOST standard output and error.
func (g *Gost) LogPath() string { return g.logPath }

// Alive reports whether the GOST process is running. After Stop returns, it
// reports the state of the process Stop was called for.
func (g *Gost) Alive() bool { return g.alive.Load() }

// Stop terminates the process and waits for it to exit. It is idempotent,
// bounded to a few seconds, and safe to call from any goroutine.
func (g *Gost) Stop() {
	g.mu.Lock()
	cmd, exited, pipe := g.cmd, g.exited, g.logPipe
	g.cmd, g.exited, g.logPipe = nil, nil, nil
	g.mu.Unlock()

	if cmd == nil || cmd.Process == nil || exited == nil {
		return
	}

	// The normal path: ask GOST to quit, then insist.
	if err := cmd.Process.Signal(syscall.SIGTERM); err == nil && waitClosed(exited, gostStopGrace) {
		return
	}
	if err := cmd.Process.Kill(); err == nil && waitClosed(exited, gostKillGrace) {
		return
	}

	// Sandboxes that deny kill(2) leave no way to signal the child. Break the
	// pipe that carries its log instead: the next line GOST writes to stdout
	// or stderr raises SIGPIPE, which a Go process treats as fatal on fd 1 and
	// fd 2. GOST dies while it answers the request that made it log, so the
	// request itself usually fails; only the exit matters.
	if pipe != nil {
		_ = pipe.Close()
	}
	for attempt := 0; attempt < gostForceAttempts && !isClosed(exited); attempt++ {
		g.forceLogWrite()
		waitClosed(exited, gostForceTimeout/gostForceAttempts)
	}

	if !isClosed(exited) {
		g.mu.Lock()
		g.stopErr = fmt.Errorf("GOST did not exit after SIGTERM, SIGKILL and %d attempts to break its log pipe", gostForceAttempts)
		g.mu.Unlock()
	}
}

// Restart stops the process and starts it again with the same configuration
// file and the same management API port, then waits for the API to be ready.
// Services created through the API do not survive it.
//
// Restart fails the test when the old process cannot be stopped or the API
// does not come back, so call it from the test goroutine.
func (g *Gost) Restart() {
	g.t.Helper()

	g.Stop()
	if g.Alive() {
		g.t.Fatalf("testfixture: GOST %s did not stop, so it cannot be restarted on %s", g.bin, g.apiAddr)
	}
	g.start()
}

func (g *Gost) writeConfig(level string) {
	g.t.Helper()

	if level == "" {
		level = gostDefaultLogLevel
	}
	cfg := gostConfig{
		API: gostAPIConfig{
			Addr: g.apiAddr,
			Auth: gostAuthConfig{Username: g.username, Password: g.password},
		},
		Log: gostLogConfig{Level: level},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		g.t.Fatalf("testfixture: marshal GOST config: %v", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(g.cfgPath, raw, 0o600); err != nil {
		g.t.Fatalf("testfixture: write GOST config %s: %v", g.cfgPath, err)
	}
}

func (g *Gost) start() {
	g.t.Helper()

	if !waitPortBindable(g.apiAddr, gostPortFreeTimeout) {
		g.t.Fatalf("testfixture: management API port %s is still in use; GOST cannot start", g.apiAddr)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		g.t.Fatalf("testfixture: create GOST log pipe: %v", err)
	}
	logFile, err := os.OpenFile(g.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		g.t.Fatalf("testfixture: open GOST log %s: %v", g.logPath, err)
	}

	cmd := exec.Command(g.bin, "-C", g.cfgPath)
	cmd.Dir = filepath.Dir(g.cfgPath)
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = logFile.Close()
		g.t.Fatalf("testfixture: start GOST %s: %v", g.bin, err)
	}
	// Only the child may hold the write end, otherwise the pipe never breaks.
	_ = pw.Close()

	exited := make(chan struct{})
	g.mu.Lock()
	g.cmd = cmd
	g.exited = exited
	g.logPipe = pr
	g.exitErr = nil
	g.stopErr = nil
	g.mu.Unlock()
	g.alive.Store(true)

	// Copy the child's output into the log file until the child exits or Stop
	// breaks the pipe.
	go func() {
		_, _ = io.Copy(logFile, pr)
		_ = pr.Close()
		_ = logFile.Close()
	}()

	go func() {
		waitErr := cmd.Wait()
		g.mu.Lock()
		g.exitErr = waitErr
		g.mu.Unlock()
		g.alive.Store(false)
		close(exited)
	}()

	if err := g.waitReady(exited); err != nil {
		g.t.Fatalf("testfixture: GOST %s is not ready on %s: %v\n--- %s (last %d bytes) ---\n%s",
			g.bin, g.apiAddr, err, g.logPath, gostLogTail, g.tailLog())
	}
}

// waitReady polls the management API until an authenticated
// GET /config/services answers HTTP 200, the process exits, or the deadline
// passes.
func (g *Gost) waitReady(exited <-chan struct{}) error {
	deadline := time.Now().Add(gostReadyTimeout)

	var last error
	for {
		select {
		case <-exited:
			g.mu.Lock()
			exitErr := g.exitErr
			g.mu.Unlock()
			return fmt.Errorf("process exited before the API answered (wait: %v; last probe: %v)", exitErr, last)
		default:
		}

		status, err := g.probe()
		switch {
		case err != nil:
			last = err
		case status == http.StatusOK:
			return nil
		default:
			last = fmt.Errorf("GET /config/services answered HTTP %d", status)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s (last probe: %v)", gostReadyTimeout, last)
		}
		time.Sleep(gostPollInterval)
	}
}

func (g *Gost) probe() (int, error) {
	req, err := http.NewRequest(http.MethodGet, g.BaseURL()+"/config/services", nil)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(g.username, g.password)

	resp, err := g.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// forceLogWrite makes GOST emit a log line so that a broken log pipe kills it.
// A service that cannot bind logs an error, and a service that starts logs
// "listening on ..."; either write raises SIGPIPE once the pipe is broken. The
// outcome of the requests is irrelevant, so their errors are dropped.
func (g *Gost) forceLogWrite() {
	name := fmt.Sprintf("testfixture-stop-%d", time.Now().UnixNano())

	// The management API address is taken, so this service cannot bind and
	// GOST logs the failure without opening a listener.
	g.postService(name, g.apiAddr)

	if port, ok := freePortQuiet(); ok {
		g.postService(name+"-ok", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
}

func (g *Gost) postService(name, addr string) {
	body := fmt.Sprintf(`{"name":%q,"addr":%q,"handler":{"type":"tcp"},"listener":{"type":"tcp"},`+
		`"forwarder":{"nodes":[{"addr":%q}]}}`, name, addr, addr)

	req, err := http.NewRequest(http.MethodPost, g.BaseURL()+"/config/services", strings.NewReader(body))
	if err != nil {
		return
	}
	req.SetBasicAuth(g.username, g.password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := gostNudgeClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func (g *Gost) tailLog() string {
	raw, err := os.ReadFile(g.logPath)
	if err != nil {
		return fmt.Sprintf("(cannot read %s: %v)", g.logPath, err)
	}
	if len(raw) > gostLogTail {
		raw = raw[len(raw)-gostLogTail:]
	}
	return string(raw)
}

// GostBinPath resolves the GOST binary: binPath when it is set, else $GOST_BIN,
// else <repo>/.tools/gost/gost.
func GostBinPath(binPath string) string {
	if binPath != "" {
		return binPath
	}
	if env := os.Getenv("GOST_BIN"); env != "" {
		return env
	}
	return filepath.Join(repoRoot(), ".tools", "gost", "gost")
}

// RequireGost returns the default GOST binary path and skips the test when the
// binary is missing, which keeps GOST-dependent tests green on machines
// without the tooling installed.
func RequireGost(t testing.TB) string {
	t.Helper()

	bin := GostBinPath("")
	if !isExecutableFile(bin) {
		t.Skipf("testfixture: GOST binary not found at %q; set $GOST_BIN or place the binary at <repo>/.tools/gost/gost", bin)
	}
	return bin
}

// repoRoot returns the directory that holds go.mod.
func repoRoot() string {
	if _, file, _, ok := runtime.Caller(0); ok {
		root := filepath.Dir(filepath.Dir(filepath.Dir(file)))
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
	}

	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

// randomToken returns n cryptographically random bytes as URL-safe base64,
// which is safe to use as an HTTP basic-auth credential.
func randomToken(t testing.TB, n int) string {
	t.Helper()

	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("testfixture: read %d random bytes: %v", n, err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode().Perm()&0o111 != 0
}

func waitClosed(closed <-chan struct{}, timeout time.Duration) bool {
	select {
	case <-closed:
		return true
	case <-time.After(timeout):
		return false
	}
}

func isClosed(closed <-chan struct{}) bool {
	select {
	case <-closed:
		return true
	default:
		return false
	}
}

// waitPortBindable reports whether addr can be bound for TCP before the
// timeout, which covers the moment a previous process still holds the port.
func waitPortBindable(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		ln, err := net.Listen("tcp4", addr)
		if err == nil {
			_ = ln.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}
