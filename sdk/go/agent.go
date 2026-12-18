// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package provenza

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode of an agent.
type Mode string

const (
	Connected  Mode = "connected"  // every call is checked and recorded by the server
	Standalone Mode = "standalone" // no server: calls go to the local signed audit log
)

// RecordMode chooses when a result is sent to the server.
type RecordMode string

const (
	RecordSync       RecordMode = "sync"       // the record is on the server when the call returns
	RecordBackground RecordMode = "background" // one round-trip on the hot path; Flush waits for the rest
)

// RecordRetries are the pauses before the 2nd and 3rd record attempt (the check lives 5 minutes).
var RecordRetries = []time.Duration{200 * time.Millisecond, time.Second}

// Config of an agent. Empty fields fall back to PROVENZA_URL, PROVENZA_TOKEN,
// PROVENZA_IDENTITY, PROVENZA_MODE and PROVENZA_AGENT_NAME.
type Config struct {
	Name            string
	ServerURL       string
	EnrollmentToken string // used once; afterwards the identity file is enough
	IdentityPath    string
	Mode            Mode
	Hybrid          bool     // add an ML-DSA-65 key next to Ed25519
	AllowedTools    []string // standalone only
	AuditLogPath    string
	FailOpen        bool // run without the server's check when it is unreachable (logged locally)
	// FailOpenTools run unchecked when the server is unreachable even if
	// FailOpen is false; FailClosedTools never do, whatever FailOpen says.
	// Tool names, or patterns with * for any run of characters ("search.*").
	// A call's own WithFailOpen wins over both; closed wins over open.
	FailOpenTools   []string
	FailClosedTools []string
	RecordMode      RecordMode
	Timeout         time.Duration // per request, default 10s
	HTTPClient      *http.Client
	Logger          *slog.Logger // where gaps and fail-open runs are reported (default slog.Default())
	// TraceContext gives the W3C traceparent of the caller's span in ctx, sent
	// with each request so Provenza puts the check and the record inside the
	// agent's own trace. Optional; the SDK has no OpenTelemetry dependency, so
	// with OpenTelemetry it is three lines (see the README). A value that is
	// not a valid traceparent is not sent. An HTTPClient whose transport is
	// otelhttp.NewTransport sends the trace context itself.
	TraceContext func(ctx context.Context) string
}

// Agent governs, records and signs an AI agent's actions.
type Agent struct {
	name        string
	mode        Mode
	identity    *Identity
	client      *client
	log         *AuditLog
	failOpen    bool
	openTools   []string
	closedTools []string
	recordMode  RecordMode
	allowed     map[string]bool
	logger      *slog.Logger
	queue       chan func()
	pending     sync.WaitGroup
	startOnce   sync.Once
}

func env(v, key string) string {
	if v != "" {
		return v
	}
	return os.Getenv(key)
}

// New loads (or creates, or enrolls) the agent's identity.
func New(ctx context.Context, cfg Config) (*Agent, error) {
	name := env(cfg.Name, "PROVENZA_AGENT_NAME")
	if name == "" {
		name = "agent"
	}
	serverURL := env(cfg.ServerURL, "PROVENZA_URL")
	token := env(cfg.EnrollmentToken, "PROVENZA_TOKEN")
	mode := Mode(env(string(cfg.Mode), "PROVENZA_MODE"))
	if mode == "" {
		mode = Standalone
		if serverURL != "" {
			mode = Connected
		}
	}
	if mode != Connected && mode != Standalone {
		return nil, &ConfigError{"Mode must be connected or standalone"}
	}
	recordMode := cfg.RecordMode
	if recordMode == "" {
		recordMode = RecordSync
	}
	if recordMode != RecordSync && recordMode != RecordBackground {
		return nil, &ConfigError{"RecordMode must be sync or background"}
	}
	path := env(cfg.IdentityPath, "PROVENZA_IDENTITY")
	if path == "" {
		path = DefaultIdentityPath(name)
	}
	logPath := cfg.AuditLogPath
	if logPath == "" {
		logPath = strings.TrimSuffix(path, ".json") + ".audit.jsonl"
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	identity, err := LoadIdentity(path)
	if err != nil {
		return nil, err
	}
	openTools, err := toolPatterns(cfg.FailOpenTools, "FailOpenTools")
	if err != nil {
		return nil, err
	}
	closedTools, err := toolPatterns(cfg.FailClosedTools, "FailClosedTools")
	if err != nil {
		return nil, err
	}
	a := &Agent{name: name, mode: mode, failOpen: cfg.FailOpen, openTools: openTools, closedTools: closedTools,
		recordMode: recordMode, logger: logger}
	if cfg.AllowedTools != nil {
		a.allowed = map[string]bool{}
		for _, t := range cfg.AllowedTools {
			a.allowed[t] = true
		}
	}

	if mode == Standalone {
		if identity == nil {
			keys, err := GenerateKeys(cfg.Hybrid)
			if err != nil {
				return nil, err
			}
			identity = &Identity{Keys: keys, Name: name}
			if err := SaveIdentity(identity, path); err != nil {
				return nil, err
			}
		}
	} else {
		if serverURL == "" && identity != nil {
			serverURL = identity.Server
		}
		serverURL = strings.TrimRight(serverURL, "/")
		if serverURL == "" {
			return nil, &ConfigError{"connected mode needs ServerURL (or PROVENZA_URL)"}
		}
		if identity != nil && identity.Server != "" && strings.TrimRight(identity.Server, "/") != serverURL {
			// never present this agent's key to a server it was not enrolled with
			return nil, &ConfigError{fmt.Sprintf("%s belongs to %s, not %s", path, identity.Server, serverURL)}
		}
		if identity == nil || identity.AgentID == nil {
			if token == "" {
				return nil, &ConfigError{"this agent is not enrolled: set EnrollmentToken (or PROVENZA_TOKEN), " +
					"issued in Provenza under Agents -> New agent"}
			}
			c, err := newClient(serverURL, "", timeout, cfg.HTTPClient, cfg.TraceContext)
			if err != nil {
				return nil, err
			}
			if identity, err = enroll(ctx, c, token, name, cfg.Hybrid); err != nil {
				return nil, err
			}
			if err := SaveIdentity(identity, path); err != nil {
				return nil, err
			}
		}
		if a.client, err = newClient(serverURL, identity.APIKey, timeout, cfg.HTTPClient, cfg.TraceContext); err != nil {
			return nil, err
		}
	}
	a.identity = identity
	a.log = &AuditLog{Path: logPath, keys: identity.Keys, agent: name}
	return a, nil
}

// Mode the agent runs in.
func (a *Agent) Mode() Mode { return a.mode }

// AgentID on the server (nil in standalone mode).
func (a *Agent) AgentID() *int64 { return a.identity.AgentID }

// Fingerprint of the agent's key - give it to whoever verifies its signatures.
func (a *Agent) Fingerprint() string { return a.identity.Keys.Fingerprint() }

// Identity of the agent.
func (a *Agent) Identity() *Identity { return a.identity }

// AuditLog is the local log (standalone mode, gaps, fail-open runs).
func (a *Agent) AuditLog() *AuditLog { return a.log }

// Credentials are the server URL and agent key, for clients of Provenza's gateways.
func (a *Agent) Credentials() (serverURL, apiKey string, err error) {
	if a.client == nil || a.client.apiKey == "" {
		return "", "", &ConfigError{"this needs a connected, enrolled agent"}
	}
	return a.client.serverURL, a.client.apiKey, nil
}

// --- chains ---------------------------------------------------------------------

type chainKey struct{}

// WithChain makes governed calls under ctx act within this delegation chain.
func WithChain(ctx context.Context, chainID int64) context.Context {
	return context.WithValue(ctx, chainKey{}, chainID)
}

func chainOf(ctx context.Context) *int64 {
	if id, ok := ctx.Value(chainKey{}).(int64); ok {
		return &id
	}
	return nil
}

// --- the task a person gave ---------------------------------------------------------

type mandateKey struct{}

// WithTask makes governed calls under ctx act for this task a person gave
// (the id from CurrentTask): each signed request names it, Provenza refuses a
// call outside it, and the action's Proof of Authority starts with the person
// who gave it (docs/proof-of-authority.md).
func WithTask(ctx context.Context, mandateID int64) context.Context {
	return context.WithValue(ctx, mandateKey{}, mandateID)
}

func mandateOf(ctx context.Context) *int64 {
	if id, ok := ctx.Value(mandateKey{}).(int64); ok {
		return &id
	}
	return nil
}

// CurrentTask is the task a person gave this agent, in force ({"id", "task",
// "tools", "expires_at", ...}), or nil.
func (a *Agent) CurrentTask(ctx context.Context) (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	id := a.AgentID()
	if id == nil {
		return nil, fmt.Errorf("provenza: the agent has no id")
	}
	res, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/agents/%d/mandates/current", *id), nil, true)
	if err != nil {
		return nil, err
	}
	m, _ := res["mandate"].(map[string]any)
	return m, nil
}

// --- the protocol -----------------------------------------------------------------

// Check is the server's verdict for one proposed call, bound to it.
type Check struct {
	CheckID      string
	Decision     string // allowed | denied | pending_approval
	Reason       string
	Tool         string
	ActionType   string
	Input        any // the arguments as the server received them
	ChainID      *int64
	IncidentType string
	PolicyID     *int64
	// ReasonCode is the server's stable code for the verdict
	// (docs/pvp/reason-codes.md); Checked, the argument rules it checked, with
	// the values sent. Empty before Provenza 0.6.0.
	ReasonCode string
	Checked    []map[string]any
	// Permit is the signed permit of an allowed check: the tool verifies it
	// (provenza.permit in Python, permit.ts in JS) and runs nothing without it.
	Permit string
	// State is the state the call was checked in (WithState) and StateSHA256
	// its hash; nil and "" when it came without one.
	State       map[string]any
	StateSHA256 string
}

// Allowed tells whether the call may run.
func (c *Check) Allowed() bool { return c.Decision == "allowed" }

// PermitHeader carries the permit to the tool.
const PermitHeader = "Provenza-Permit"

// PermitHeaders returns the header to send the tool with the call (send the
// checked input as the JSON body), or an empty map for a refused check.
func (c *Check) PermitHeaders() map[string]string {
	if c.Permit == "" {
		return map[string]string{}
	}
	return map[string]string{PermitHeader: c.Permit}
}

type callOptions struct {
	actionType string
	outputOf   func(any) any
	version    string
	digest     string
	failOpen   *bool
	stateOf    func(ctx context.Context, args map[string]any) (any, error)
	state      map[string]any // read just before the check
}

// MaxStateBytes is the most state a call may carry (canonical JSON) - a person reads it.
const MaxStateBytes = 4096

// Option adjusts one governed call.
type Option func(*callOptions)

// WithActionType sets the action type (default tool_call).
func WithActionType(t string) Option { return func(o *callOptions) { o.actionType = t } }

// WithOutput chooses what is recorded of a result (default: the result).
func WithOutput(f func(any) any) Option { return func(o *callOptions) { o.outputOf = f } }

// WithToolVersion reports the tool's version and manifest digest (Tool Registry pins).
func WithToolVersion(version, digest string) Option {
	return func(o *callOptions) { o.version, o.digest = version, digest }
}

// WithFailOpen sets what this call does when the server is unreachable:
// true runs it unchecked (logged locally), false refuses it - whatever the
// agent's FailOpen, FailOpenTools and FailClosedTools say.
func WithFailOpen(open bool) Option { return func(o *callOptions) { o.failOpen = &open } }

// WithState reads the state the call depends on (a balance, a record's
// version) from its arguments, right before the check: a person approves the
// call in exactly this state, and the approved call runs only if it is still
// the same. An error reading it stops the call - it is not checked, and does
// not run. The state is a JSON object of at most MaxStateBytes.
func WithState(read func(ctx context.Context, args map[string]any) (any, error)) Option {
	return func(o *callOptions) { o.stateOf = read }
}

// WithStateValue is WithState for a state already read.
func WithStateValue(state any) Option {
	return WithState(func(context.Context, map[string]any) (any, error) { return state, nil })
}

// stateValue is the state as it is sent and hashed.
func stateValue(v any) (map[string]any, error) {
	j, err := toJSON(v)
	if err != nil {
		return nil, fmt.Errorf("provenza: state: %w", err)
	}
	m, ok := j.(map[string]any)
	if !ok {
		return nil, errors.New("provenza: state must be a JSON object (a map or a struct)")
	}
	text, err := Canonical(m)
	if err != nil {
		return nil, fmt.Errorf("provenza: state: %w", err)
	}
	if len(text) > MaxStateBytes {
		return nil, fmt.Errorf("provenza: state is more than %d bytes as canonical JSON", MaxStateBytes)
	}
	return m, nil
}

// ToolPattern reports whether a tool name matches a pattern: exact, or with *
// standing for any run of characters ("search.*", "*.read"). The same in the
// Python and JS SDKs.
func ToolPattern(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	first, last := parts[0], parts[len(parts)-1]
	if !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) {
		return false
	}
	pos, end := len(first), len(name)-len(last)
	if pos > end {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(name[pos:end], part)
		if i < 0 {
			return false
		}
		pos += i + len(part)
	}
	return true
}

func toolPatterns(list []string, what string) ([]string, error) {
	for _, p := range list {
		if p == "" {
			return nil, &ConfigError{what + ": every entry must be a non-empty tool name or pattern"}
		}
	}
	return append([]string(nil), list...), nil
}

// RunsUnchecked reports whether a tool runs without its check when the
// server can't be reached (no WithFailOpen on the call): FailClosedTools
// first (a match always refuses), then FailOpenTools, then FailOpen.
func (a *Agent) RunsUnchecked(tool string) bool {
	for _, p := range a.closedTools {
		if ToolPattern(p, tool) {
			return false
		}
	}
	for _, p := range a.openTools {
		if ToolPattern(p, tool) {
			return true
		}
	}
	return a.failOpen
}

func (a *Agent) runsUnchecked(tool string, o callOptions) bool {
	if o.failOpen != nil {
		return *o.failOpen
	}
	return a.RunsUnchecked(tool)
}

func options(opts []Option) callOptions {
	o := callOptions{actionType: "tool_call"}
	for _, f := range opts {
		f(&o)
	}
	return o
}

// argsObject is the call's arguments as the server will receive them: a JSON object.
func argsObject(args any) (map[string]any, error) {
	if args == nil {
		return map[string]any{}, nil
	}
	v, err := toJSON(args)
	if err != nil {
		return nil, fmt.Errorf("provenza: tool arguments: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("provenza: tool arguments must be a JSON object (a map or a struct) - that is what policies inspect")
	}
	return m, nil
}

func asOutput(result any) any {
	if result == nil {
		return nil
	}
	v, err := toJSON(result)
	if err != nil {
		s := fmt.Sprint(result)
		if len(s) > 2000 {
			s = s[:2000]
		}
		return map[string]any{"repr": s}
	}
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{"result": v}
}

func (a *Agent) connected() (*client, error) {
	if a.client == nil {
		return nil, &ConfigError{"this needs connected mode"}
	}
	return a.client, nil
}

func (a *Agent) check(ctx context.Context, tool string, input map[string]any, o callOptions) (*Check, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	chain := chainOf(ctx)
	stateHash := ""
	if o.stateOf != nil {
		raw, err := o.stateOf(ctx, input)
		if err != nil {
			return nil, &stateError{err}
		}
		if o.state, err = stateValue(raw); err != nil {
			return nil, err
		}
		if stateHash, err = ContentHash(o.state); err != nil {
			return nil, err
		}
	}
	body, err := a.signedRequest(tool, input, o, chain, mandateOf(ctx))
	if err != nil {
		return nil, err
	}
	res, err := c.post(ctx, "/agents/actions/check", body, true)
	if err != nil {
		return nil, err
	}
	return &Check{CheckID: str(res, "check_id"), Decision: str(res, "decision"), Reason: str(res, "reason"), Tool: tool,
		ActionType: o.actionType, Input: input, ChainID: chain, IncidentType: str(res, "incident_type"),
		PolicyID: optInt(res, "policy_id"), ReasonCode: str(res, "reason_code"), Checked: objects(res, "checked"),
		Permit: str(res, "permit"), State: o.state, StateSHA256: stateHash}, nil
}

// stateError: the state function failed - the call is not checked and does
// not run, whatever FailOpen says (it is not the server being unreachable).
type stateError struct{ err error }

func (e *stateError) Error() string { return "provenza: reading the call's state: " + e.err.Error() }
func (e *stateError) Unwrap() error { return e.err }

// signedRequest is the agent's signed action.request: what /agents/actions/check
// and the HTTP tool gateway verify.
func (a *Agent) signedRequest(tool string, input map[string]any, o callOptions, chain, mandate *int64) (map[string]any, error) {
	body := map[string]any{"agent_id": a.AgentID(), "chain_id": chain, "action_type": o.actionType,
		"tool_name": tool, "input": input}
	if o.version != "" {
		body["tool_version"] = o.version
	}
	if o.digest != "" {
		body["tool_digest"] = o.digest
	}
	// signed, with a single-use nonce and the time: the server refuses a check
	// the agent did not sign, so a stolen API key alone gets nothing
	inputHash, err := ContentHash(input)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body["nonce"], body["issued_at"] = hex.EncodeToString(nonce), time.Now().Unix()
	payload := map[string]any{
		"type": "action.request", "agent_id": a.AgentID(), "chain_id": chain, "action_type": o.actionType,
		"tool_name": tool, "input_sha256": inputHash, "tool_version": nilIfEmpty(o.version),
		"tool_digest": nilIfEmpty(o.digest), "nonce": body["nonce"], "issued_at": body["issued_at"]}
	if mandate != nil {
		// signed only when named, as the server builds it
		payload["mandate_id"], body["mandate_id"] = *mandate, *mandate
	}
	if o.state != nil {
		// ... and the state the call depends on only when there is one
		stateHash, err := ContentHash(o.state)
		if err != nil {
			return nil, err
		}
		payload["state_sha256"], body["state"] = stateHash, o.state
	}
	sig, pq, err := a.identity.Keys.Sign(payload)
	if err != nil {
		return nil, err
	}
	body["signature"] = sig
	if pq != "" {
		body["pq_signature"] = pq
	}
	return body, nil
}

// Invoke calls an HTTP tool registered in Provenza: the server checks, calls
// the API with the credential it holds and records, in one operation. The
// agent never holds the API's credential. The result is the server's answer
// (decision, reason, action_id, status, body - or error / withheld); a
// refusal is a *DeniedError.
func (a *Agent) Invoke(ctx context.Context, tool string, args any) (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	input, err := argsObject(args)
	if err != nil {
		return nil, err
	}
	body, err := a.signedRequest(tool, input, options(nil), chainOf(ctx), mandateOf(ctx))
	if err != nil {
		return nil, err
	}
	res, err := c.post(ctx, "/http-tools/call", body, true)
	if err != nil {
		return nil, err
	}
	if d := str(res, "decision"); d != "allowed" {
		if d == "" {
			d = "denied"
		}
		return nil, &DeniedError{Tool: tool, Reason: str(res, "reason"), Decision: d,
			IncidentType: str(res, "incident_type"), ActionID: optInt(res, "action_id"),
			ReasonCode: str(res, "reason_code")}
	}
	return res, nil
}

// Check asks before doing something that is not governed through Call.
func (a *Agent) Check(ctx context.Context, tool string, args any, opts ...Option) (*Check, error) {
	input, err := argsObject(args)
	if err != nil {
		return nil, err
	}
	return a.check(ctx, tool, input, options(opts))
}

// Record records what was done under a check (once); it retries a server that is down.
func (a *Agent) Record(ctx context.Context, chk *Check, output any, duration time.Duration) (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	out := asOutput(output)
	inHash, err := ContentHash(chk.Input)
	if err != nil {
		return nil, err
	}
	outHash, err := ContentHash(out)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{"check_id": chk.CheckID, "agent_id": a.AgentID(), "chain_id": chk.ChainID,
		"action_type": chk.ActionType, "tool_name": chk.Tool, "input_sha256": inHash, "output_sha256": outHash}
	sig, pq, err := a.identity.Keys.Sign(payload)
	if err != nil {
		return nil, err
	}
	var dur *int64
	if duration > 0 {
		ms := duration.Milliseconds()
		dur = &ms
	}
	body := map[string]any{"agent_id": a.AgentID(), "chain_id": chk.ChainID, "action_type": chk.ActionType,
		"tool_name": chk.Tool, "input": chk.Input, "output": out, "duration_ms": dur, "check_id": chk.CheckID,
		"signature": sig, "pq_signature": nilIfEmpty(pq)}
	pauses := append([]time.Duration{0}, RecordRetries...)
	for attempt, pause := range pauses {
		if pause > 0 {
			select {
			case <-time.After(pause):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		res, err := c.post(ctx, "/agents/actions/record", body, true)
		if err == nil {
			return res, nil
		}
		var unavailable *UnavailableError
		var refused *RequestError
		if errors.As(err, &unavailable) && attempt < len(pauses)-1 {
			continue
		}
		if errors.As(err, &refused) && refused.Status == 409 && attempt > 0 {
			return map[string]any{"check_id": chk.CheckID, "note": "recorded by an earlier attempt"}, nil
		}
		return nil, err
	}
	return nil, errors.New("unreachable")
}

// Delegate hands a task and a subset of this agent's rights to another agent
// (signed, single-use nonce). Tools nil = the delegating agent's own tools.
func (a *Agent) Delegate(ctx context.Context, toAgentID int64, task string, capabilities, tools []string,
	expiresIn time.Duration) (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	caps := append([]string{}, capabilities...)
	sorted := append([]string{}, caps...)
	sort.Strings(sorted)
	var exp any
	if expiresIn > 0 {
		exp = int64(expiresIn / time.Second)
	}
	payload := map[string]any{"from_agent_id": a.AgentID(), "to_agent_id": toAgentID, "task": task,
		"delegated_capabilities": sorted, "chain_id": chainOf(ctx), "nonce": hex.EncodeToString(nonce),
		"issued_at": time.Now().Unix(), "expires_in": exp}
	var delegatedTools any
	if tools != nil {
		set := map[string]bool{}
		uniq := []string{}
		for _, t := range tools {
			if !set[t] {
				set[t] = true
				uniq = append(uniq, t)
			}
		}
		sort.Strings(uniq)
		payload["delegated_tools"] = uniq
		delegatedTools = tools
	}
	sig, pq, err := a.identity.Keys.Sign(payload)
	if err != nil {
		return nil, err
	}
	res, err := c.post(ctx, fmt.Sprintf("/agents/%d/delegate", *a.AgentID()), map[string]any{
		"to_agent_id": toAgentID, "task": task, "delegated_capabilities": caps, "delegated_tools": delegatedTools,
		"chain_id": payload["chain_id"], "nonce": payload["nonce"], "issued_at": payload["issued_at"],
		"expires_in": exp, "signature": sig, "pq_signature": nilIfEmpty(pq)}, true)
	if err != nil {
		return nil, err
	}
	// a delegation that started a chain: this agent signs which chain its first hop started
	if chainOf(ctx) == nil {
		bind, err := a.chainBind(res, payload)
		if err != nil {
			return nil, err
		}
		if bind != nil {
			if _, err := c.post(ctx, fmt.Sprintf("/agents/%d/delegation-chains/%d/bind", *a.AgentID(),
				*optInt(res, "chain_id")), bind, true); err != nil {
				res["bound"] = false
				a.logger.Warn("provenza: the chain was not bound to its first hop", "chain_id", res["chain_id"], "err", err)
			} else {
				res["bound"] = true
			}
		}
	}
	return res, nil
}

// chainBind: the chain.bind statement for a delegation that started a chain, or
// nil when the server names no chain root (an older server). The first hop is
// signed before the chain has an id; this binds the two (docs/agent-signing.md).
// Its SHA-256 is computed here: a server that names another one is refused.
func (a *Agent) chainBind(res, payload map[string]any) (map[string]any, error) {
	named, _ := res["chain_root"].(string)
	chainID := optInt(res, "chain_id")
	if named == "" || chainID == nil {
		return nil, nil
	}
	msg, err := Canonical(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(msg))
	root := hex.EncodeToString(sum[:])
	if named != root {
		return nil, fmt.Errorf("provenza: the server names another first hop for chain %d (%.16s, not %.16s)",
			*chainID, named, root)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	statement := map[string]any{"type": "chain.bind", "agent_id": a.AgentID(), "chain_id": *chainID,
		"chain_root": root, "nonce": hex.EncodeToString(nonce), "issued_at": time.Now().Unix()}
	sig, pq, err := a.identity.Keys.Sign(statement)
	if err != nil {
		return nil, err
	}
	return map[string]any{"chain_root": root, "nonce": statement["nonce"], "issued_at": statement["issued_at"],
		"signature": sig, "pq_signature": nilIfEmpty(pq)}, nil
}

// --- the governed path ------------------------------------------------------------

// Call governs one call: check, run fn only if allowed, record. args (a map or a
// struct) is what policies inspect. A refusal is a *DeniedError, the server
// unreachable an *UnavailableError - in both cases fn did not run.
func Call[T any](ctx context.Context, a *Agent, tool string, args any, fn func(context.Context) (T, error),
	opts ...Option) (T, error) {
	var zero T
	o := options(opts)
	input, err := argsObject(args)
	if err != nil {
		return zero, err
	}
	out := func(r any) any {
		if o.outputOf != nil {
			return asOutput(o.outputOf(r))
		}
		return asOutput(r)
	}

	if a.mode == Standalone {
		if a.allowed != nil && !a.allowed[tool] {
			reason := "not in this agent's AllowedTools (standalone)"
			if _, err := a.local(tool, o.actionType, input, nil, 0, "denied", reason); err != nil {
				return zero, err
			}
			return zero, &DeniedError{Tool: tool, Reason: reason, Decision: "denied"}
		}
		return runLocal(ctx, a, tool, o.actionType, input, fn, out, "recorded")
	}

	chk, err := a.check(ctx, tool, input, o)
	if err != nil {
		var unavailable *UnavailableError
		var unread *stateError
		if errors.As(err, &unavailable) && !errors.As(err, &unread) {
			if a.runsUnchecked(tool, o) {
				a.logger.Warn("provenza: server unreachable, running unchecked (FailOpen)", "tool", tool)
				return runLocal(ctx, a, tool, o.actionType, input, fn, out, "unchecked")
			}
			// fail closed: fn did not run; the refusal is in the local, signed log
			if lerr := a.unavailable(tool, o.actionType, input, err); lerr != nil {
				a.logger.Warn("provenza: could not write the refusal to the local audit log", "tool", tool, "error", lerr)
			}
		}
		return zero, err
	}
	if !chk.Allowed() {
		res := a.tryRecord(ctx, chk, nil, 0)
		return zero, &DeniedError{Tool: tool, Reason: chk.Reason, Decision: chk.Decision,
			IncidentType: chk.IncidentType, CheckID: chk.CheckID, ActionID: optInt(res, "id"),
			ReasonCode: chk.ReasonCode, Checked: chk.Checked}
	}
	started := time.Now()
	result, err := fn(ctx)
	if err != nil {
		a.recordAfter(ctx, chk, map[string]any{"error": fmt.Sprintf("%T", err)}, time.Since(started))
		return result, err
	}
	a.recordAfter(ctx, chk, out(result), time.Since(started))
	return result, nil
}

func runLocal[T any](ctx context.Context, a *Agent, tool, actionType string, input map[string]any,
	fn func(context.Context) (T, error), out func(any) any, status string) (T, error) {
	started := time.Now()
	result, err := fn(ctx)
	var output any
	if err != nil {
		output = map[string]any{"error": fmt.Sprintf("%T", err)}
	} else {
		output = out(result)
	}
	if _, lerr := a.local(tool, actionType, input, output, time.Since(started), status, ""); lerr != nil && err == nil {
		err = lerr
	}
	return result, err
}

func (a *Agent) local(tool, actionType string, input, output any, d time.Duration, status, reason string) (map[string]any, error) {
	in, err := ContentHash(input)
	if err != nil {
		return nil, err
	}
	o, err := ContentHash(output)
	if err != nil {
		return nil, err
	}
	return a.log.Append(map[string]any{"status": status, "tool": tool, "action_type": actionType,
		"input_sha256": in, "output_sha256": o, "duration_ms": d.Milliseconds(), "reason": reason})
}

// unavailable writes a fail-closed refusal to the local audit log: the call
// did not run, so there is no output - only its arguments' hash and why.
func (a *Agent) unavailable(tool, actionType string, input any, cause error) error {
	in, err := ContentHash(input)
	if err != nil {
		return err
	}
	msg := []rune(cause.Error())
	if len(msg) > 200 {
		msg = msg[:200]
	}
	_, err = a.log.Append(map[string]any{"status": "unavailable", "tool": tool, "action_type": actionType,
		"input_sha256": in, "reason": "UnavailableError: " + string(msg)})
	return err
}

func (a *Agent) recordAfter(ctx context.Context, chk *Check, output any, d time.Duration) {
	if a.recordMode != RecordBackground {
		a.tryRecord(ctx, chk, output, d)
		return
	}
	a.startOnce.Do(func() {
		a.queue = make(chan func(), 1024)
		go func() { // one worker: records are sent in order
			for job := range a.queue {
				job()
			}
		}()
	})
	a.pending.Add(1)
	detached := context.WithoutCancel(ctx) // the call has returned; its context may be cancelled
	a.queue <- func() {
		defer a.pending.Done()
		a.tryRecord(detached, chk, output, d)
	}
}

// tryRecord records, or writes a signed gap to the local log when the server cannot.
func (a *Agent) tryRecord(ctx context.Context, chk *Check, output any, d time.Duration) map[string]any {
	res, err := a.Record(ctx, chk, output, d)
	if err == nil {
		return res
	}
	in, _ := ContentHash(chk.Input)
	out, _ := ContentHash(asOutput(output))
	reason := err.Error()
	if len(reason) > 200 {
		reason = reason[:200]
	}
	if _, lerr := a.log.Append(map[string]any{"status": "unrecorded", "tool": chk.Tool, "action_type": chk.ActionType,
		"check_id": chk.CheckID, "input_sha256": in, "output_sha256": out, "duration_ms": d.Milliseconds(),
		"reason": reason}); lerr != nil {
		a.logger.Error("provenza: could not write the gap to the local audit log", "tool", chk.Tool, "err", lerr)
	}
	a.logger.Warn("provenza: the call ran but could not be recorded on the server; the gap is in the local audit log",
		"tool", chk.Tool, "log", a.log.Path, "err", err)
	return nil
}

// Flush waits for background records.
func (a *Agent) Flush() { a.pending.Wait() }

// Close flushes background records.
func (a *Agent) Close() error {
	a.Flush()
	return nil
}
