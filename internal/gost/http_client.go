package gost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultTimeout bounds one management API request when HTTPConfig.Timeout is
// zero. It is deliberately shorter than the reconciler tick so a stuck API can
// never stall a whole round.
const DefaultTimeout = 10 * time.Second

const (
	// servicesPath is the collection endpoint. There is no /api prefix in
	// v3.3.3 unless api.pathPrefix is configured; a prefix configured that way is
	// carried by HTTPConfig.BaseURL instead.
	servicesPath      = "/config/services"
	limitersPath      = "/config/limiters"
	unlimitedMetadata = "goward.bandwidthUnlimited"

	// maxResponseBytes caps how much of a response is read. GOST answers are a
	// few hundred bytes; anything far larger is a misconfigured peer.
	maxResponseBytes = 1 << 20

	// stateReady is the only service state that can be reported as listening.
	stateReady = "ready"

	// listeningMessage is the evidence v3.3.3 logs once a listener is bound:
	// "service <name> is listening on [::]:<port>". A ready state alone is not
	// proof, so both are required.
	listeningMessage = "is listening on"
)

// Business error codes carried in the JSON body of a failed call. The HTTP
// status alone is not enough: v3.3.3 answers a bind failure with HTTP 500 (the
// api package itself would use 409) and a missing service with HTTP 400.
const (
	codeInvalidRequest int64 = 40001
	codeDuplicate      int64 = 40002
	codeCreateFailed   int64 = 40003
	codeServiceMissing int64 = 40004
)

// HTTPClient talks to one dedicated GOST instance over its management API.
// It holds no per-request state and is safe for concurrent use.
type HTTPClient struct {
	baseURL  string
	username string
	password string
	http     *http.Client
}

var _ Client = (*HTTPClient)(nil)

// NewHTTPClient validates cfg and returns a client. A zero Timeout means
// DefaultTimeout. Credentials are optional here on purpose: the configuration
// layer is responsible for refusing to start without them in production, and a
// client without them simply gets ErrUnauthorized.
func NewHTTPClient(cfg HTTPConfig) (*HTTPClient, error) {
	raw := strings.TrimSpace(cfg.BaseURL)
	if raw == "" {
		return nil, fmt.Errorf("%w: gost api base URL is empty", ErrInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: gost api base URL %q: %v", ErrInvalid, raw, err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("%w: gost api base URL %q must use http or https", ErrInvalid, raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%w: gost api base URL %q has no host", ErrInvalid, raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: gost api base URL %q must not carry credentials, use HTTPConfig.Username and Password", ErrInvalid, raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: gost api base URL %q must not carry a query or fragment", ErrInvalid, raw)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	return &HTTPClient{
		baseURL:  strings.TrimRight(u.String(), "/"),
		username: cfg.Username,
		password: cfg.Password,
		http:     &http.Client{Timeout: timeout},
	}, nil
}

// CreateService implements Client.
func (c *HTTPClient) CreateService(ctx context.Context, spec ServiceSpec) error {
	if err := ValidateSpec(spec); err != nil {
		return err
	}
	resp, err := c.call(ctx, http.MethodPost, servicesPath, newServiceConfig(spec))
	if err != nil {
		return err
	}
	return resp.failure(http.MethodPost, servicesPath)
}

// DeleteService implements Client. ErrNotFound is returned only for the one
// answer that proves the service is gone: HTTP 400 with business code 40004.
// Every other failure keeps the caller's port reserved.
func (c *HTTPClient) DeleteService(ctx context.Context, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	path := c.servicePath(name)
	resp, err := c.call(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	return resp.failure(http.MethodDelete, path)
}

// GetService implements Client. It returns (nil, nil) when the service does not
// exist; existence is decided by data == null, never by the status code.
func (c *HTTPClient) GetService(ctx context.Context, name string) (*ServiceState, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	path := c.servicePath(name)
	resp, err := c.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if !resp.ok() {
		err := resp.failure(http.MethodGet, path)
		if errors.Is(err, ErrNotFound) {
			// GOST confirmed the service is gone; that is the caller's (nil, nil).
			return nil, nil
		}
		return nil, err
	}

	var got struct {
		Data *serviceObject `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &got); err != nil {
		return nil, fmt.Errorf("%w: GET %s: decode response: %v", ErrUnavailable, path, err)
	}
	if got.Data == nil {
		return nil, nil
	}
	state := got.Data.state()
	return &state, nil
}

// ListServices implements Client. It returns every service the instance knows
// about, including names outside this project's namespace.
func (c *HTTPClient) ListServices(ctx context.Context) ([]ServiceState, error) {
	resp, err := c.call(ctx, http.MethodGet, servicesPath, nil)
	if err != nil {
		return nil, err
	}
	if !resp.ok() {
		return nil, resp.failure(http.MethodGet, servicesPath)
	}

	var got struct {
		Data struct {
			List []serviceObject `json:"list"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &got); err != nil {
		return nil, fmt.Errorf("%w: GET %s: decode response: %v", ErrUnavailable, servicesPath, err)
	}

	// list is null when the instance has no services, which decodes to an empty
	// slice here so callers can range without a nil check.
	states := make([]ServiceState, 0, len(got.Data.List))
	for _, svc := range got.Data.List {
		states = append(states, svc.state())
	}
	return states, nil
}

// Ping implements Client. It reads the service list, the endpoint every other
// call depends on, so success also proves the credentials are accepted.
func (c *HTTPClient) Ping(ctx context.Context) error {
	resp, err := c.call(ctx, http.MethodGet, servicesPath, nil)
	if err != nil {
		return err
	}
	return resp.failure(http.MethodGet, servicesPath)
}

// EnsureBandwidth implements Client. Replacing a limiter resets its token
// buckets, so leave matching configurations alone on periodic reconciliation.
func (c *HTTPClient) EnsureBandwidth(ctx context.Context, userID int64, mbps int) error {
	if userID <= 0 || mbps < 0 {
		return ErrInvalid
	}
	name := BandwidthName(userID)
	path := limitersPath + "/" + name
	resp, err := c.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if err := resp.failure(http.MethodGet, path); err != nil {
		return err
	}
	type limiterConfig struct {
		Name   string   `json:"name"`
		Limits []string `json:"limits"`
	}
	var observed struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &observed); err != nil || len(observed.Data) == 0 {
		return fmt.Errorf("%w: missing limiter data for %s", ErrUnavailable, name)
	}
	var current *struct {
		limiterConfig
		Plugin *json.RawMessage `json:"plugin"`
		HTTP   *json.RawMessage `json:"http"`
		File   *json.RawMessage `json:"file"`
		Redis  *json.RawMessage `json:"redis"`
	}
	if err := json.Unmarshal(observed.Data, &current); err != nil {
		return fmt.Errorf("%w: invalid limiter data for %s", ErrUnavailable, name)
	}
	bytesPerSecond := int64(mbps) * 125_000
	want := limiterConfig{
		Name:   name,
		Limits: []string{fmt.Sprintf("$ %dB %dB", bytesPerSecond, bytesPerSecond)},
	}
	if current != nil && current.Name == want.Name && slices.Equal(current.Limits, want.Limits) &&
		current.Plugin == nil && current.HTTP == nil && current.File == nil && current.Redis == nil {
		return nil
	}
	method := http.MethodPut
	if current == nil {
		method, path = http.MethodPost, limitersPath
	}
	resp, err = c.call(ctx, method, path, want)
	if err != nil {
		return err
	}
	return resp.failure(method, path)
}

func (c *HTTPClient) servicePath(name string) string {
	return servicesPath + "/" + url.PathEscape(name)
}

// apiResponse is one decoded HTTP exchange.
type apiResponse struct {
	status int
	body   []byte
}

func (r *apiResponse) ok() bool {
	return r.status >= http.StatusOK && r.status < http.StatusMultipleChoices
}

// failure maps a failed exchange onto the package sentinels. It returns nil for
// a 2xx response. Only "HTTP 400 + code 40004" becomes ErrNotFound; an
// unrecognised body, an unknown business code, a route 404 or any other status
// is ErrUnavailable so that a caller never releases a port on a guess.
func (r *apiResponse) failure(method, path string) error {
	if r.ok() {
		return nil
	}
	if r.status == http.StatusUnauthorized || r.status == http.StatusForbidden {
		return fmt.Errorf("%w: %s %s: HTTP %d", ErrUnauthorized, method, path, r.status)
	}

	var apiErr apiError
	if err := json.Unmarshal(r.body, &apiErr); err != nil || apiErr.Code == 0 {
		return fmt.Errorf("%w: %s %s: HTTP %d: %s", ErrUnavailable, method, path, r.status, snippet(r.body))
	}

	switch {
	case apiErr.Code == codeServiceMissing && r.status == http.StatusBadRequest:
		return fmt.Errorf("%w: %s %s: %s", ErrNotFound, method, path, apiErr.Msg)
	case apiErr.Code == codeDuplicate:
		return fmt.Errorf("%w: %s %s: %s", ErrConflict, method, path, apiErr.Msg)
	case apiErr.Code == codeCreateFailed:
		// 40003 is what v3.3.3 returns when the service could not be built or its
		// listener could not be bound, which is exactly "not listening".
		return fmt.Errorf("%w: %s %s: %s", ErrBind, method, path, apiErr.Msg)
	case apiErr.Code == codeInvalidRequest:
		return fmt.Errorf("%w: %s %s: %s", ErrInvalid, method, path, apiErr.Msg)
	}
	return fmt.Errorf("%w: %s %s: HTTP %d code %d: %s", ErrUnavailable, method, path, r.status, apiErr.Code, apiErr.Msg)
}

// apiError is the JSON body of a GOST business error.
type apiError struct {
	Code int64  `json:"code"`
	Msg  string `json:"msg"`
}

// call performs exactly one request. It never retries: retry and backoff belong
// to the caller. Transport failures become ErrUnavailable, and neither the
// Basic auth header nor the credentials ever appear in a returned error.
func (c *HTTPClient) call(ctx context.Context, method, path string, payload any) (*apiResponse, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: %s %s: encode request: %v", ErrInvalid, method, path, err)
		}
		body = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: build request: %v", ErrInvalid, method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: %s", ErrUnavailable, method, path, transportErr(err))
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: read response: %s", ErrUnavailable, method, path, transportErr(err))
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("%w: %s %s: response exceeds %d bytes", ErrUnavailable, method, path, maxResponseBytes)
	}
	return &apiResponse{status: resp.StatusCode, body: data}, nil
}

// transportErr describes a transport failure without repeating the request URL
// (which carries no credentials anyway) or the auth header.
func transportErr(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Timeout() {
			return "timeout: " + uerr.Err.Error()
		}
		return uerr.Err.Error()
	}
	return err.Error()
}

// snippet renders a response body inside an error message: single line, capped
// so a stray HTML page cannot flood the log.
func snippet(body []byte) string {
	text := strings.Join(strings.Fields(string(body)), " ")
	if text == "" {
		return "(empty body)"
	}
	const limit = 200
	if utf8.RuneCountInString(text) > limit {
		return string([]rune(text)[:limit]) + "..."
	}
	return text
}

// serviceConfigRequest is the body sent to POST /config/services. It is the
// subset of GOST's ServiceConfig this project sets; every other field keeps its
// GOST default.
type serviceConfigRequest struct {
	Name      string          `json:"name"`
	Addr      string          `json:"addr"`
	Handler   typeConfig      `json:"handler"`
	Listener  listenerConfig  `json:"listener"`
	Forwarder forwarderConfig `json:"forwarder"`
	Limiter   string          `json:"limiter,omitempty"`
	Metadata  map[string]any  `json:"metadata,omitempty"`
}

type typeConfig struct {
	Type string `json:"type"`
}

type listenerConfig struct {
	Type string `json:"type"`
	// Metadata is emitted for UDP listeners only. An empty map is omitted so a
	// plain TCP service stays minimal.
	Metadata map[string]any `json:"metadata,omitempty"`
}

type forwarderConfig struct {
	Nodes []nodeConfig `json:"nodes"`
}

type nodeConfig struct {
	Addr string `json:"addr"`
}

func newServiceConfig(spec ServiceSpec) serviceConfigRequest {
	cfg := serviceConfigRequest{
		Name:      spec.Name,
		Addr:      spec.Listen,
		Handler:   typeConfig{Type: string(spec.Protocol)},
		Listener:  listenerConfig{Type: string(spec.Protocol)},
		Forwarder: forwarderConfig{Nodes: []nodeConfig{{Addr: spec.Target}}},
	}
	if spec.BandwidthLimiter != "" {
		cfg.Limiter = spec.BandwidthLimiter
		cfg.Metadata = map[string]any{
			"limiter.scope": "service", "limiter.refreshInterval": "1s",
		}
		if spec.BandwidthUnlimited {
			cfg.Metadata[unlimitedMetadata] = true
		}
	}
	if spec.Protocol == ProtocolUDP {
		metadata := map[string]any{}
		if spec.UDPKeepalive {
			metadata["keepAlive"] = true
		}
		if spec.UDPIdleTTL > 0 {
			metadata["ttl"] = durationString(spec.UDPIdleTTL)
		}
		if len(metadata) > 0 {
			cfg.Listener.Metadata = metadata
		}
	}
	return cfg
}

// durationString renders a listener duration the way GOST parses it. Whole
// seconds keep the familiar "60s" spelling instead of time.Duration's "1m0s"
// so a configured value is recognisable in the GOST object.
func durationString(d time.Duration) string {
	if d > 0 && d%time.Second == 0 {
		return strconv.FormatInt(int64(d/time.Second), 10) + "s"
	}
	return d.String()
}

// serviceObject is the subset of a GOST service object this project reads.
type serviceObject struct {
	Name     string                     `json:"name"`
	Addr     string                     `json:"addr"`
	Limiter  string                     `json:"limiter"`
	Metadata map[string]json.RawMessage `json:"metadata"`
	Handler  struct {
		Type string `json:"type"`
	} `json:"handler"`
	Listener struct {
		Type string `json:"type"`
	} `json:"listener"`
	Status struct {
		State  string         `json:"state"`
		Events []serviceEvent `json:"events"`
	} `json:"status"`
}

type serviceEvent struct {
	Time int64  `json:"time"`
	Msg  string `json:"msg"`
}

func (o serviceObject) state() ServiceState {
	proto := Protocol(o.Handler.Type)
	if proto == "" {
		proto = Protocol(o.Listener.Type)
	}
	state := ServiceState{
		Name:               o.Name,
		Addr:               o.Addr,
		Protocol:           proto,
		State:              o.Status.State,
		BandwidthLimiter:   o.Limiter,
		BandwidthUnlimited: string(o.Metadata[unlimitedMetadata]) == "true",
	}
	if n := len(o.Status.Events); n > 0 {
		state.LastEvent = o.Status.Events[n-1].Msg
	}
	state.Listening = state.State == stateReady && hasListeningEvent(o.Status.Events)
	return state
}

func hasListeningEvent(events []serviceEvent) bool {
	for _, event := range events {
		if strings.Contains(event.Msg, listeningMessage) {
			return true
		}
	}
	return false
}
