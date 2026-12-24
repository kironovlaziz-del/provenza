// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

// Package client talks to Provenza's sensor API with the sensor's key.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

const apiPrefix = "/api/v1/egress-sensor"

type Client struct {
	base string
	key  string
	http *http.Client

	// when Provenza last answered, on the monotonic clock (the local kill
	// switch counts the time offline from it)
	mu       sync.Mutex
	answered time.Time
}

// Answered: when Provenza last answered (zero: not since the start).
func (c *Client) Answered() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answered
}

func New(s config.Settings) (*Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the sensor talks to Provenza directly
	if s.CAFile != "" {
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", s.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		base: strings.TrimRight(s.ProvenzaURL, "/"),
		key:  s.Key,
		http: &http.Client{Timeout: 20 * time.Second, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// ErrUnauthorized: the key was revoked or is wrong. The sensor keeps the
// policy it has.
var ErrUnauthorized = errors.New("Provenza refused the sensor key (revoked?)")

func (c *Client) do(ctx context.Context, method, path string, body any, hdr map[string]string) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+apiPrefix+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Sensor-Key", c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	// a refused key (a revoked sensor, or someone answering in Provenza's place) is no
	// contact: the offline time keeps running and the kill switch engages
	if resp.StatusCode < 500 && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		c.mu.Lock()
		c.answered = time.Now()
		c.mu.Unlock()
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		resp.Body.Close()
		return nil, ErrUnauthorized
	}
	return resp, nil
}

// PolicyWait: how long the control plane may hold a policy request open
// waiting for a change (well inside the client's 20 s timeout).
const PolicyWait = 15

// LongPollHeader: the control plane held the request (PolicyWait) - an
// answer may come back at once, without the sensor waiting in between.
const LongPollHeader = "X-Provenza-Long-Poll"

// Policy fetches the policy; (nil, nil) when it is still `version`. With
// wait, a control plane that knows how holds the request until the policy
// changes or PolicyWait seconds have passed (held tells which), so a kill
// switch reaches the sensor at once instead of at its next poll.
func (c *Client) Policy(ctx context.Context, version string, wait bool) (p *config.Policy, held bool, err error) {
	hdr := map[string]string{}
	if version != "" {
		hdr["If-None-Match"] = `"` + version + `"`
	}
	path := "/config"
	if wait && version != "" {
		path += fmt.Sprintf("?wait=%d", PolicyWait)
	}
	resp, err := c.do(ctx, http.MethodGet, path, nil, hdr)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	held = resp.Header.Get(LongPollHeader) == "1"
	if resp.StatusCode == http.StatusNotModified {
		return nil, held, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, held, fmt.Errorf("policy: HTTP %d", resp.StatusCode)
	}
	var got config.Policy
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&got); err != nil {
		return nil, held, fmt.Errorf("policy: %w", err)
	}
	if err := got.Check(); err != nil {
		return nil, held, err
	}
	return &got, held, nil
}

// HTTPError is a non-2xx answer from the control plane.
type HTTPError struct {
	Path   string
	Status int
}

func (e *HTTPError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.Path, e.Status) }

// IsPermanent reports whether sending the same request again cannot help:
// the control plane understood it and refused it (a 4xx other than a
// timeout or rate limit). A revoked key is not permanent here - it comes
// back as ErrUnauthorized, and an admin may fix it.
func IsPermanent(err error) bool {
	var he *HTTPError
	if !errors.As(err, &he) {
		return false
	}
	return he.Status/100 == 4 && he.Status != http.StatusRequestTimeout && he.Status != http.StatusTooManyRequests
}

// MaxBatch is the most events one request carries (the API's limit).
const MaxBatch = 500

// SendError says how many events of a batch were accepted before a request
// failed: those must not be sent again.
type SendError struct {
	Sent int
	Err  error
}

func (e *SendError) Error() string { return fmt.Sprintf("after %d events: %v", e.Sent, e.Err) }
func (e *SendError) Unwrap() error { return e.Err }

func (c *Client) post(ctx context.Context, path string, body any) error {
	resp, err := c.do(ctx, http.MethodPost, path, body, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return &HTTPError{Path: path, Status: resp.StatusCode}
	}
	return nil
}

// Heartbeat is what the sensor reports about itself.
type Heartbeat struct {
	Hostname       string           `json:"hostname"`
	Version        string           `json:"version"`
	Kernel         string           `json:"kernel"`
	ConfigVersion  *string          `json:"config_version,omitempty"`
	Enforcing      bool             `json:"enforcing"`
	Hooks          []string         `json:"hooks,omitempty"`
	Workloads      []WorkloadReport `json:"workloads,omitempty"`
	Warnings       []string         `json:"warnings,omitempty"`
	Errors         []string         `json:"errors,omitempty"`
	DroppedEvents  uint64           `json:"dropped_events"`
	AllowedTotal   uint64           `json:"allowed_total,omitempty"`
	DeniedTotal    uint64           `json:"denied_total,omitempty"`
	ObservedTotal  uint64           `json:"observed_total,omitempty"`
	AllowedPerMin  uint64           `json:"allowed_per_min"`
	DeniedPerMin   uint64           `json:"denied_per_min"`
	ObservedPerMin uint64           `json:"observed_per_min"`

	// The signed policy this sensor follows (nil: none configured) and the
	// egress proxies it lets out (docs/pvp/edge.md, section 5).
	SignedPolicy *SignedPolicyReport `json:"signed_policy,omitempty"`
	ProxyRuns    []ProxyRunReport    `json:"proxy_runs,omitempty"`

	// BPF LSM: "active", "inactive" (the boot line lacks bpf), "prepared"
	// (it will have it after a reboot) or "unavailable"
	BPFLSM string `json:"bpf_lsm,omitempty"`

	// The host's services and containers, when the list changed (nil: as
	// last sent). daemon/units.go
	Units *[]HostUnit `json:"units,omitempty"`

	// What became of the organization's own places on this host, when it
	// changed (nil: as last sent). daemon/places.go
	Places *[]PlaceReport `json:"places,omitempty"`
}

// PlaceReport: one of the organization's own places on this host.
type PlaceReport struct {
	Path  string `json:"path"`
	State string `json:"state"` // held | waiting | absent | failed | unsupported
}

// HostUnit is a systemd service or a container on the sensor's host.
type HostUnit struct {
	Kind    string `json:"kind"`              // service | container
	Name    string `json:"name,omitempty"`    // the unit, or the container's name when known
	Runtime string `json:"runtime,omitempty"` // docker | podman (containers)
	ID      string `json:"id,omitempty"`      // a container's short id
	Cgroup  string `json:"cgroup"`            // its cgroup, relative to the cgroup root
}

// SignedPolicyReport: what the sensor verified itself.
type SignedPolicyReport struct {
	Pin     string `json:"pin"`               // "pinned" or "tofu"
	Release int    `json:"release,omitempty"` // the last release verified here; 0: none yet
	Error   string `json:"error,omitempty"`
	// set while the local kill switch isolates every workload
	KillSwitch string `json:"kill_switch,omitempty"`
}

// ProxyRunReport is one `provenza-sensor --proxy run` cgroup.
type ProxyRunReport struct {
	Cgroup    string `json:"cgroup"`
	State     string `json:"state"` // verified | held
	Reason    string `json:"reason,omitempty"`
	Processes int    `json:"processes"`
	SHA256    string `json:"sha256,omitempty"`        // the binary that was let out
	Config    string `json:"config_sha256,omitempty"` // the configuration it runs with
}

type WorkloadReport struct {
	ID        uint32 `json:"id"`
	Cgroups   int    `json:"cgroups"`
	Processes int    `json:"processes"`
	// A nil slice serializes as null, which the backend rejects for a
	// List[str]; omit it, and the schema's default_factory fills it.
	Privileged []string `json:"privileged,omitempty"`

	// DNS proxy counters for this workload's listener, accumulated since
	// the sensor started. Zeroed on the backend when a sensor restarts.
	// Omitted when the workload has no DNS listener (dns: off), so an older
	// backend that does not know these fields simply sees no change.
	DNSPort    uint16 `json:"dns_port,omitempty"`
	DNSTotal   uint64 `json:"dns_total,omitempty"`
	DNSAllowed uint64 `json:"dns_allowed,omitempty"`
	DNSDenied  uint64 `json:"dns_denied,omitempty"`
}

// Heartbeat sends the sensor's state and reads the control plane's answer:
// a (possibly empty) list of commands to run. A backend older than the
// command feature answers 204 with no body; that is not an error, the
// sensor just has nothing new to do.
func (c *Client) Heartbeat(ctx context.Context, h Heartbeat) (*HeartbeatResponse, error) {
	resp, err := c.do(ctx, http.MethodPost, "/heartbeat", h, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &HeartbeatResponse{}, nil
	}
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("/heartbeat: HTTP %d: %s", resp.StatusCode, body)
	}
	var out HeartbeatResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("/heartbeat: decode: %w", err)
	}
	return &out, nil
}

// AckCommand reports the fate of one command back to the control plane.
// "executing" is sent before the work starts, so a detach that kills the
// daemon is recorded; "done" and "failed" close it out. result carries the
// sensor's own state for dump-state, error carries the reason for failed.
func (c *Client) AckCommand(ctx context.Context, id int, status string, result any, errMsg string) error {
	body := map[string]any{"status": status}
	if result != nil {
		body["result"] = result
	}
	if errMsg != "" {
		body["error"] = errMsg
	}
	return c.post(ctx, fmt.Sprintf("/commands/%d/ack", id), body)
}

// KeyRegistration: what the control plane says of the sensor's own key.
type KeyRegistration struct {
	SensorID       int    `json:"sensor_id"`
	OrgID          int    `json:"org_id"`
	KeyFingerprint string `json:"key_fingerprint"`
}

// RegisterKey registers the sensor's own Ed25519 public key (base64) - once:
// a different key later is refused (409), a new key is a new sensor.
func (c *Client) RegisterKey(ctx context.Context, publicKey string) (*KeyRegistration, error) {
	resp, err := c.do(ctx, http.MethodPost, "/key", map[string]string{"public_key": publicKey}, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, &HTTPError{Path: "/key", Status: resp.StatusCode}
	}
	var out KeyRegistration
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("/key: %w", err)
	}
	if out.SensorID <= 0 || out.OrgID <= 0 {
		return nil, errors.New("/key: empty response")
	}
	return &out, nil
}

// StopAck sends the sensor's signed acknowledgement of a stop; the answer's
// status is "acknowledged" or "late".
func (c *Client) StopAck(ctx context.Context, statement map[string]any, signature string) (string, error) {
	return c.signedStatement(ctx, "/stop-acks", statement, signature)
}

// StopAttest sends the sensor's signed answer to a check of a stop ("is it
// still stopped?"); the answer's status is "answered".
func (c *Client) StopAttest(ctx context.Context, statement map[string]any, signature string) (string, error) {
	return c.signedStatement(ctx, "/stop-attestations", statement, signature)
}

func (c *Client) signedStatement(ctx context.Context, path string, statement map[string]any,
	signature string) (string, error) {
	resp, err := c.do(ctx, http.MethodPost, path, map[string]any{"statement": statement,
		"signature": signature}, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return "", &HTTPError{Path: path, Status: resp.StatusCode}
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return out.Status, nil
}

// PolicyRelease fetches the signed policy releases after release `after`
// (GET /policy-release): the raw body, which the caller verifies itself.
func (c *Client) PolicyRelease(ctx context.Context, after int) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/policy-release?after=%d", after), nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("/policy-release: HTTP %d", resp.StatusCode)
	}
	return body, nil
}

// SigningKey fetches the public half of the organization's command signing
// key and the sensor's own id. Called once at enroll; the sensor caches
// both on disk, so it can verify a command even when the control plane is
// unreachable.
func (c *Client) SigningKey(ctx context.Context) (*SigningKeyResponse, error) {
	resp, err := c.do(ctx, http.MethodGet, "/signing-key", nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("/signing-key: HTTP %d: %s", resp.StatusCode, body)
	}
	var out SigningKeyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("/signing-key: decode: %w", err)
	}
	return &out, nil
}

// Violation as the API takes it.
type Violation struct {
	WorkloadID uint32     `json:"workload_id"`
	Action     string     `json:"action"`
	Kind       string     `json:"kind"`
	Protocol   string     `json:"protocol"`
	DstIP      *string    `json:"dst_ip,omitempty"`
	DstPort    *int       `json:"dst_port,omitempty"`
	DstName    *string    `json:"dst_name,omitempty"`
	Comm       *string    `json:"comm,omitempty"`
	Cgroup     *string    `json:"cgroup,omitempty"`
	Isolated   bool       `json:"isolated"`
	Count      uint64     `json:"count"`
	Ts         *time.Time `json:"ts,omitempty"`
}

// Violations posts the events in requests of at most MaxBatch. On a failure
// the error is a *SendError telling how many were already accepted.
func (c *Client) Violations(ctx context.Context, vs []Violation) error {
	sent := 0
	for len(vs) > 0 {
		n := min(len(vs), MaxBatch)
		if err := c.post(ctx, "/violations", map[string]any{"events": vs[:n]}); err != nil {
			return &SendError{Sent: sent, Err: err}
		}
		vs = vs[n:]
		sent += n
	}
	return nil
}

// Activity as the API takes it: same shape as Violation, but emitted only
// for sampled allowed connections. Kept as a distinct Go type so the two
// streams cannot be mixed up at compile time.
type Activity struct {
	WorkloadID uint32     `json:"workload_id"`
	Action     string     `json:"action"`
	Kind       string     `json:"kind"`
	Protocol   string     `json:"protocol"`
	DstIP      *string    `json:"dst_ip,omitempty"`
	DstPort    *int       `json:"dst_port,omitempty"`
	DstName    *string    `json:"dst_name,omitempty"`
	Comm       *string    `json:"comm,omitempty"`
	Cgroup     *string    `json:"cgroup,omitempty"`
	Isolated   bool       `json:"isolated"`
	Count      uint64     `json:"count"`
	Ts         *time.Time `json:"ts,omitempty"`
}

// Activities posts sampled allowed connections. Batches are bounded the same
// way Violations are: at most 500 per request.
func (c *Client) Activities(ctx context.Context, as []Activity) error {
	sent := 0
	for len(as) > 0 {
		n := min(len(as), MaxBatch)
		if err := c.post(ctx, "/activity", map[string]any{"events": as[:n]}); err != nil {
			return &SendError{Sent: sent, Err: err}
		}
		as = as[n:]
		sent += n
	}
	return nil
}

// Containment: what the sensor did to a workload's processes (frozen,
// killed, thawed) or could not do (refused, failed). Provenza records each
// in the organization's audit log.
type Containment struct {
	WorkloadID uint32    `json:"workload_id"`
	Action     string    `json:"action"`
	Cgroup     string    `json:"cgroup"`
	Processes  int       `json:"processes"`
	Reason     string    `json:"reason,omitempty"`
	Ts         time.Time `json:"ts"`
}

// Containments posts them, at most MaxBatch per request.
func (c *Client) Containments(ctx context.Context, cs []Containment) error {
	sent := 0
	for len(cs) > 0 {
		n := min(len(cs), MaxBatch)
		if err := c.post(ctx, "/containment", map[string]any{"events": cs[:n]}); err != nil {
			return &SendError{Sent: sent, Err: err}
		}
		cs = cs[n:]
		sent += n
	}
	return nil
}

// ---------------------------------------------------------------- cache

// SavePolicy keeps the last policy on disk (0600), so the sensor enforces it
// after a restart even when Provenza cannot be reached.
func SavePolicy(dir string, p *config.Policy) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".policy.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "policy.json"))
}

func LoadPolicy(dir string) (*config.Policy, error) {
	b, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return nil, err
	}
	var p config.Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, p.Check()
}

// ---------------------------------------------------------------- commands

// CommandPayload is the payload of one queued command, in the exact form
// it was signed on the control plane. The field order matches the
// alphabetical order of the JSON keys (the Python side uses RFC 8785 JCS
// canonicalization): expires_at, id, issued_at, kind, org_id, sensor_id.
// encoding/json emits struct fields in declaration order, so this
// ordering is what makes Go and Python produce the same bytes.
type CommandPayload struct {
	ExpiresAt string `json:"expires_at"`
	ID        int    `json:"id"`
	IssuedAt  string `json:"issued_at"`
	Kind      string `json:"kind"`

	// Only set for kind == "update-signing-key". Empty on every other
	// command, and omitted by encoding/json, so the canonical bytes of
	// existing commands stay the same.
	//
	// Field order below matches the alphabetical order the Python side
	// applies (RFC 8785 JCS): expires_at, id, issued_at, kind,
	// new_public_key, org_id, previous_valid_until, sensor_id.
	// encoding/json writes struct fields in declaration order, so this
	// ordering is what makes the two ends produce the same bytes.
	NewPublicKey string `json:"new_public_key,omitempty"`

	OrgID int `json:"org_id"`

	PreviousValidUntil string `json:"previous_valid_until,omitempty"`

	SensorID int `json:"sensor_id"`
}

// Command is one queued command as the backend sends it: the payload it
// signed, and the Ed25519 signature over the canonical form of that
// payload. Expiry is not a separate field: it is inside the payload, so
// the value the sensor trusts is the one that was signed.
type Command struct {
	ID        int            `json:"id"`
	Kind      string         `json:"kind"`
	Payload   CommandPayload `json:"payload"`
	Signature string         `json:"signature"`
	// Proof: the administrator's signed command (internal/trust.VerifyCommand),
	// kept as sent - its numbers must stay as the server wrote them.
	Proof json.RawMessage `json:"proof,omitempty"`
}

// HeartbeatResponse is what the control plane sends back for a heartbeat.
// An empty Commands is the normal case.
type HeartbeatResponse struct {
	Commands []Command `json:"commands"`
}

// SigningKeyResponse is what /signing-key returns: the public key the
// sensor verifies command signatures against, and the sensor's own id.
type SigningKeyResponse struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	SensorID    int    `json:"sensor_id"`

	// Set while the organization is in a key rotation grace period. The
	// sensor verifies a command against the current key first, then
	// against this one until PreviousValidUntil passes.
	PreviousPublicKey  string `json:"previous_public_key,omitempty"`
	PreviousValidUntil string `json:"previous_valid_until,omitempty"`
}
