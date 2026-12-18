// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package provenza

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake is an in-memory Provenza that verifies signatures for real.
type fake struct {
	mu             sync.Mutex
	chainRoot      string           // set: the chain root a lying server names for a new chain
	binds          []map[string]any // chain.bind statements received
	verdicts       map[string]string
	checks         map[string]map[string]any
	order          []string
	records        []map[string]any
	down           map[string]bool
	recordFailures int
	publicKey      string
	nonces         map[string]bool
	n              int
	srv            *httptest.Server
	egressTargets  []any  // what /agents/egress-check names (default: a closed local port)
	beaconURL      string // where the beacon is
}

func newFake(t *testing.T) *fake {
	f := &fake{verdicts: map[string]string{}, checks: map[string]map[string]any{}, down: map[string]bool{},
		nonces: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fake) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	if f.down[path] {
		reply(w, 503, map[string]any{"detail": "down"})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	_ = dec.Decode(&body)
	switch {
	case path == "/agent-enrollment/challenge":
		reply(w, 200, map[string]any{"challenge": strings.Repeat("c", 32), "org_id": 1, "enrollment_id": 7, "name": nil,
			"require_hybrid": false})
		return
	case path == "/agent-enrollment/enroll":
		name, _ := body["name"].(string)
		statement := map[string]any{"type": "provenza.agent.enroll", "v": 1, "challenge": strings.Repeat("c", 32),
			"org_id": 1, "enrollment_id": 7, "public_key": body["public_key"], "pq_public_key": nil, "name": name}
		pub, _ := body["public_key"].(string)
		sig, _ := body["signature"].(string)
		if !verifySignatures(statement, sig, "", pub, "") {
			reply(w, 400, map[string]any{"detail": "bad enrollment signature"})
			return
		}
		f.publicKey = pub
		fp, _ := Fingerprint(pub, "")
		reply(w, 200, map[string]any{"agent_id": 42, "api_key": "pvz_agent_key", "name": name, "key_fingerprint": fp})
		return
	}
	if r.Header.Get("X-Agent-Key") != "pvz_agent_key" {
		reply(w, 401, map[string]any{"detail": "agent_identity.invalid_key"})
		return
	}
	switch {
	case path == "/agents/actions/check":
		// what the server verifies: the agent's signature over the request, a fresh nonce
		inHash, _ := ContentHash(body["input"])
		payload := map[string]any{"type": "action.request", "agent_id": body["agent_id"], "chain_id": body["chain_id"],
			"action_type": body["action_type"], "tool_name": body["tool_name"], "input_sha256": inHash,
			"tool_version": body["tool_version"], "tool_digest": body["tool_digest"], "nonce": body["nonce"],
			"issued_at": body["issued_at"]}
		if m, named := body["mandate_id"]; named {
			payload["mandate_id"] = m // signed only when named
		}
		if st, sent := body["state"]; sent {
			payload["state_sha256"], _ = ContentHash(st) // ... and the state only when sent
		}
		sig, _ := body["signature"].(string)
		nonce, _ := body["nonce"].(string)
		if !verifySignatures(payload, sig, "", f.publicKey, "") || nonce == "" || f.nonces[nonce] {
			reply(w, 401, map[string]any{"detail": "action.invalid_signature"})
			return
		}
		f.nonces[nonce] = true
		f.n++
		token := fmt.Sprintf("chk_%040d", f.n)
		decision := f.verdicts[body["tool_name"].(string)]
		if decision == "" {
			decision = "allowed"
		}
		body["decision"] = decision
		f.checks[token] = body
		f.order = append(f.order, token)
		out := map[string]any{"decision": decision, "reason": "policy says " + decision, "check_id": token}
		switch decision {
		case "allowed":
			out["permit"] = "permit-of-" + token
			out["reason_code"] = "ok"
		case "denied":
			out["reason_code"] = "argument.max_exceeded"
			out["checked"] = []any{map[string]any{"policy": "limits", "tool": "*", "arg": "amount", "op": "max",
				"limit": 10, "effect": "deny", "outcome": "violated", "value": 100}}
		default:
			out["reason_code"] = "approval.required"
		}
		reply(w, 200, out)
	case path == "/agents/42/mandates/current":
		reply(w, 200, map[string]any{"mandate": map[string]any{"id": 3, "task": "Reconcile the October invoices"}})
	case path == "/agents/42/attestation/challenge":
		reply(w, 200, map[string]any{"agent_id": 42, "challenge": strings.Repeat("a", 64), "kind": "oidc"})
	case path == "/agents/42/attestation":
		ev, _ := body["evidence"].(string)
		sum := sha256.Sum256([]byte(ev))
		sig, _ := body["signature"].(string)
		if !verifySignatures(map[string]any{"type": "provenza.agent.attestation", "v": 1, "challenge": strings.Repeat("a", 64),
			"agent_id": 42, "kind": "oidc", "evidence_sha256": hex.EncodeToString(sum[:])}, sig, "", f.publicKey, "") {
			reply(w, 401, map[string]any{"detail": "attestation.bad_agent_signature"})
			return
		}
		reply(w, 200, map[string]any{"ok": true, "evidence": ev})
	case path == "/agents/egress-check":
		targets := f.egressTargets
		if targets == nil {
			targets = []any{"127.0.0.1:9"}
		}
		reply(w, 200, map[string]any{"check_id": 5, "targets": targets, "beacon_url": f.beaconURL})
	case path == "/agents/egress-check/5/report":
		results, _ := body["results"].([]any)
		sort.Slice(results, func(i, j int) bool {
			return results[i].(map[string]any)["target"].(string) < results[j].(map[string]any)["target"].(string)
		})
		payload := map[string]any{"type": "egress.report", "agent_id": 42, "check_id": 5,
			"results": results, "beacon_reached": body["beacon_reached"]}
		sig, _ := body["signature"].(string)
		if !verifySignatures(payload, sig, "", f.publicKey, "") {
			reply(w, 401, map[string]any{"detail": "egress_check.invalid_signature"})
			return
		}
		open := body["beacon_reached"] == true
		for _, r := range results {
			open = open || r.(map[string]any)["reachable"] == true
		}
		verdict := "confined"
		if open {
			verdict = "open"
		}
		reply(w, 200, map[string]any{"check_id": 5, "verdict": verdict})
	case path == "/http-tools/call":
		// the HTTP tool gateway: the same signed request; it checks, calls and records itself
		inHash, _ := ContentHash(body["input"])
		payload := map[string]any{"type": "action.request", "agent_id": body["agent_id"], "chain_id": body["chain_id"],
			"action_type": body["action_type"], "tool_name": body["tool_name"], "input_sha256": inHash,
			"tool_version": nil, "tool_digest": nil, "nonce": body["nonce"], "issued_at": body["issued_at"]}
		sig, _ := body["signature"].(string)
		if !verifySignatures(payload, sig, "", f.publicKey, "") {
			reply(w, 401, map[string]any{"detail": "action.invalid_signature"})
			return
		}
		decision := f.verdicts[body["tool_name"].(string)]
		if decision == "" {
			reply(w, 200, map[string]any{"decision": "allowed", "action_id": 9, "status": 200,
				"body": map[string]any{"echo": body["input"]}})
			return
		}
		reply(w, 200, map[string]any{"decision": decision, "reason": "policy says " + decision, "action_id": 10})
	case path == "/agents/actions/record":
		if f.recordFailures > 0 {
			f.recordFailures--
			reply(w, 503, map[string]any{"detail": "down"})
			return
		}
		token, _ := body["check_id"].(string)
		chk := f.checks[token]
		if chk == nil {
			reply(w, 404, map[string]any{"detail": "Unknown check_id"})
			return
		}
		if chk["used"] == true {
			reply(w, 409, map[string]any{"detail": "check_id already used"})
			return
		}
		inHash, _ := ContentHash(body["input"])
		outHash, _ := ContentHash(body["output"])
		payload := map[string]any{"check_id": token, "agent_id": body["agent_id"], "chain_id": body["chain_id"],
			"action_type": body["action_type"], "tool_name": body["tool_name"], "input_sha256": inHash, "output_sha256": outHash}
		sig, _ := body["signature"].(string)
		if !verifySignatures(payload, sig, "", f.publicKey, "") {
			reply(w, 400, map[string]any{"detail": "Invalid action signature"})
			return
		}
		chk["used"] = true
		f.records = append(f.records, body)
		reply(w, 200, map[string]any{"id": len(f.records), "policy_check_result": chk["decision"]})
	case strings.HasSuffix(path, "/delegate"):
		caps := []string{}
		for _, c := range body["delegated_capabilities"].([]any) {
			caps = append(caps, c.(string))
		}
		sort.Strings(caps)
		payload := map[string]any{"from_agent_id": 42, "to_agent_id": body["to_agent_id"], "task": body["task"],
			"delegated_capabilities": caps, "chain_id": body["chain_id"], "nonce": body["nonce"],
			"issued_at": body["issued_at"], "expires_in": body["expires_in"]}
		if tools, ok := body["delegated_tools"].([]any); ok {
			set := map[string]bool{}
			uniq := []string{}
			for _, t := range tools {
				if !set[t.(string)] {
					set[t.(string)] = true
					uniq = append(uniq, t.(string))
				}
			}
			sort.Strings(uniq)
			payload["delegated_tools"] = uniq
		}
		sig, _ := body["signature"].(string)
		out := map[string]any{"chain_id": 5, "verified": verifySignatures(payload, sig, "", f.publicKey, "")}
		if body["chain_id"] == nil {
			// a new chain: its identity is the first hop's hash (a lying server names another)
			msg, _ := Canonical(payload)
			sum := sha256.Sum256([]byte(msg))
			out["chain_root"] = hex.EncodeToString(sum[:])
			if f.chainRoot != "" {
				out["chain_root"] = f.chainRoot
			}
		}
		reply(w, 200, out)
	case strings.HasPrefix(path, "/agents/42/delegation-chains/") && strings.HasSuffix(path, "/bind"):
		statement := map[string]any{"type": "chain.bind", "agent_id": 42, "chain_id": 5,
			"chain_root": body["chain_root"], "nonce": body["nonce"], "issued_at": body["issued_at"]}
		sig, _ := body["signature"].(string)
		if !verifySignatures(statement, sig, "", f.publicKey, "") {
			reply(w, 401, map[string]any{"detail": "chain.invalid_signature"})
			return
		}
		f.binds = append(f.binds, statement)
		reply(w, 200, map[string]any{"chain_id": 5, "chain_root": body["chain_root"], "bound_at": "2026-12-13T00:00:00Z"})
	default:
		reply(w, 404, map[string]any{"detail": "not found"})
	}
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func connected(t *testing.T, f *fake, mutate ...func(*Config)) *Agent {
	t.Helper()
	cfg := Config{Name: "billing-bot", ServerURL: f.srv.URL, EnrollmentToken: "pvz_enr_" + strings.Repeat("x", 20),
		IdentityPath: filepath.Join(t.TempDir(), "id.json"), Logger: quiet()}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEnrollsOnceIntoAPrivateSharedFormatFile(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	if *a.AgentID() != 42 || f.publicKey != a.Identity().Keys.PublicKey {
		t.Fatal("not enrolled with the generated key")
	}
	idPath := filepath.Join(filepath.Dir(a.AuditLog().Path), "id.json")
	st, _ := os.Stat(idPath)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(idPath)
	for _, k := range []string{"server", "agent_id", "api_key", "private_key", "public_key", "pq_private_key", "pq_public_key", "key_fingerprint"} {
		if !strings.Contains(string(raw), `"`+k+`"`) {
			t.Errorf("identity file lacks %s", k)
		}
	}
	again, err := New(context.Background(), Config{ServerURL: f.srv.URL, IdentityPath: idPath, Logger: quiet()})
	if err != nil || again.Fingerprint() != a.Fingerprint() {
		t.Fatalf("reload: %v", err)
	}
	_, err = New(context.Background(), Config{ServerURL: "https://evil.test", IdentityPath: idPath})
	var cfgErr *ConfigError
	if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "belongs to") {
		t.Fatalf("an identity must never go to another server: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(idPath, 0o644)
		if _, err := LoadIdentity(idPath); err == nil || !strings.Contains(err.Error(), "readable by other users") {
			t.Fatalf("a world-readable identity must be refused: %v", err)
		}
	}
}

func TestNotEnrolledWithoutAToken(t *testing.T) {
	_, err := New(context.Background(), Config{ServerURL: "https://p.test", IdentityPath: filepath.Join(t.TempDir(), "x.json")})
	var cfgErr *ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v", err)
	}
}

type query struct {
	Query string `json:"query"`
	Limit int    `json:"limit"`
}

func TestAllowedCallRunsAndIsRecordedSigned(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	rows, err := Call(context.Background(), a, "db.read", query{Query: "select 1", Limit: 10},
		func(ctx context.Context) ([]int, error) { return []int{1, 2, 3}, nil })
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	chk := f.checks[f.order[0]]
	if chk["tool_name"] != "db.read" || chk["input"].(map[string]any)["query"] != "select 1" {
		t.Fatal(chk)
	}
	if len(f.records) != 1 { // the fake verified the signature
		t.Fatal("not recorded")
	}
}

func TestDeniedCallDoesNotRunAndIsRecorded(t *testing.T) {
	f := newFake(t)
	f.verdicts["stripe.charge"] = "denied"
	a := connected(t, f)
	ran := false
	_, err := Call(context.Background(), a, "stripe.charge", map[string]any{"amount": 100},
		func(ctx context.Context) (any, error) { ran = true; return nil, nil })
	var denied *DeniedError
	if !errors.As(err, &denied) || ran || denied.ActionID == nil || *denied.ActionID != 1 || denied.ApprovalRequired() {
		t.Fatalf("err=%v ran=%v", err, ran)
	}
	if f.records[0]["output"] != nil {
		t.Fatal("a refused attempt has no output")
	}
	// the server's stable code, and the rule that refused, for a gate to match on
	if denied.ReasonCode != "argument.max_exceeded" || len(denied.Checked) != 1 || denied.Checked[0]["arg"] != "amount" {
		t.Fatalf("code=%q checked=%v", denied.ReasonCode, denied.Checked)
	}
}

func TestPendingApprovalIsADenialOfItsOwnKind(t *testing.T) {
	f := newFake(t)
	f.verdicts["email.send"] = "pending_approval"
	a := connected(t, f)
	_, err := Call(context.Background(), a, "email.send", nil, func(ctx context.Context) (any, error) {
		t.Fatal("must not run")
		return nil, nil
	})
	var denied *DeniedError
	if !errors.As(err, &denied) || !denied.ApprovalRequired() || denied.ReasonCode != "approval.required" {
		t.Fatal(err)
	}
}

func TestFailingToolIsRecordedByTypeOnly(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	_, err := Call(context.Background(), a, "db.read", nil, func(ctx context.Context) (any, error) {
		return nil, errors.New("secret dsn")
	})
	if err == nil || f.records[0]["output"].(map[string]any)["error"] != "*errors.errorString" {
		t.Fatal(err, f.records)
	}
}

func TestFailClosedAndFailOpen(t *testing.T) {
	f := newFake(t)
	f.down["/agents/actions/check"] = true
	a := connected(t, f)
	ran := false
	_, err := Call(context.Background(), a, "db.read", nil, func(ctx context.Context) (any, error) { ran = true; return nil, nil })
	var unavailable *UnavailableError
	if !errors.As(err, &unavailable) || ran {
		t.Fatal("must fail closed")
	}
	open := connected(t, f, func(c *Config) { c.FailOpen = true })
	if v, err := Call(context.Background(), open, "db.read", nil, func(ctx context.Context) (int, error) { return 7, nil }); err != nil || v != 7 {
		t.Fatal(v, err)
	}
	entries, _ := open.AuditLog().Entries()
	if entries[len(entries)-1]["status"] != "unchecked" {
		t.Fatal(entries)
	}
	refused, _ := a.AuditLog().Entries()
	last := refused[len(refused)-1]
	if _, hasOutput := last["output_sha256"]; last["status"] != "unavailable" || last["tool"] != "db.read" || hasOutput {
		t.Fatal(last)
	}
}

func TestFailModePerTool(t *testing.T) {
	f := newFake(t)
	f.down["/agents/actions/check"] = true
	a := connected(t, f, func(c *Config) {
		c.FailOpenTools = []string{"search.*", "docs.read"}
		c.FailClosedTools = []string{"*.delete", "search.admin"}
	})
	outcome := func(ag *Agent, tool string, opts ...Option) string {
		v, err := Call(context.Background(), ag, tool, nil, func(ctx context.Context) (string, error) { return "ran", nil }, opts...)
		var unavailable *UnavailableError
		if errors.As(err, &unavailable) {
			return "refused"
		}
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for tool, want := range map[string]string{"search.web": "ran", "docs.read": "ran", "docs.write": "refused",
		"search.admin": "refused", "files.delete": "refused"} {
		if got := outcome(a, tool); got != want {
			t.Errorf("%s: %s, want %s", tool, got, want)
		}
	}
	if outcome(a, "files.delete", WithFailOpen(true)) != "ran" || outcome(a, "search.web", WithFailOpen(false)) != "refused" {
		t.Error("a call's own setting must win")
	}
	open := connected(t, f, func(c *Config) { c.FailOpen = true; c.FailClosedTools = []string{"search.admin"} })
	if outcome(open, "db.read") != "ran" || outcome(open, "search.admin") != "refused" {
		t.Error("FailClosedTools must win over FailOpen")
	}
	if problems, _ := VerifyAuditLog(a.AuditLog().Path, a.Identity().Keys.PublicKey, ""); len(problems) != 0 {
		t.Fatal(problems)
	}
	entries, _ := a.AuditLog().Entries()
	count := map[any]int{}
	for _, e := range entries {
		count[e["status"]]++
	}
	if count["unchecked"] != 3 || count["unavailable"] != 4 {
		t.Fatal(count)
	}
}

func TestToolPattern(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{{"db.read", "db.read", true}, {"db.read", "db.reads", false}, {"db.*", "db.read", true}, {"db.*", "db.", true},
		{"db.*", "dbx.read", false}, {"*.delete", "files.delete", true}, {"*.delete", "delete", false},
		{"*", "anything", true}, {"a*b*c", "abc", true}, {"a*b*c", "axbyc", true}, {"a*b*c", "acb", false},
		{"a*a", "a", false}, {"a*a", "aa", true}} {
		if got := ToolPattern(c.pattern, c.name); got != c.want {
			t.Errorf("%q %q: %v", c.pattern, c.name, got)
		}
	}
	if _, err := New(context.Background(), Config{Mode: Standalone, IdentityPath: filepath.Join(t.TempDir(), "a.json"),
		FailOpenTools: []string{"db.*", ""}}); err == nil || !strings.Contains(err.Error(), "FailOpenTools") {
		t.Error("an empty pattern must be refused", err)
	}
}

func TestRecordRetriesAndALastingFailureIsASignedGap(t *testing.T) {
	saved := RecordRetries
	RecordRetries = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { RecordRetries = saved })
	f := newFake(t)
	a := connected(t, f)
	call := func() (map[string]any, error) {
		return Call(context.Background(), a, "db.read", nil, func(ctx context.Context) (map[string]any, error) {
			return map[string]any{"ok": true}, nil
		})
	}
	f.recordFailures = 2
	if _, err := call(); err != nil || len(f.records) != 1 {
		t.Fatal(err)
	}
	f.recordFailures = 3
	if r, err := call(); err != nil || r["ok"] != true { // the tool ran: its result stands
		t.Fatal(err)
	}
	entries, _ := a.AuditLog().Entries()
	if entries[len(entries)-1]["status"] != "unrecorded" {
		t.Fatal(entries)
	}
	if problems, _ := VerifyAuditLog(a.AuditLog().Path, a.Identity().Keys.PublicKey, ""); len(problems) != 0 {
		t.Fatal(problems)
	}
}

func TestArgumentsMustBeAJSONObject(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	for _, bad := range []any{[]int{1, 2}, "text", map[string]any{"ch": make(chan int)}} {
		if _, err := Call(context.Background(), a, "db.read", bad, func(ctx context.Context) (any, error) { return nil, nil }); err == nil {
			t.Errorf("%T accepted", bad)
		}
	}
	if len(f.checks) != 0 {
		t.Fatal("nothing must reach the server")
	}
}

func TestATaskAPersonGave(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	task, err := a.CurrentTask(context.Background())
	if err != nil || task["id"].(json.Number) != "3" {
		t.Fatal(task, err)
	}
	id, _ := task["id"].(json.Number).Int64()
	for _, ctx := range []context.Context{WithTask(context.Background(), id), context.Background()} {
		if _, err := Call(ctx, a, "db.read", nil, func(ctx context.Context) (int, error) { return 1, nil }); err != nil {
			t.Fatal(err)
		}
	}
	// the fake verified each signature over the payload naming the task
	if f.checks[f.order[0]]["mandate_id"].(json.Number) != "3" || f.checks[f.order[1]]["mandate_id"] != nil {
		t.Fatal("task", f.checks)
	}
}

func TestTheStateACallDependsOn(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	balance := map[string]int{"acct-1": 500}
	var reads []map[string]any
	state := WithState(func(ctx context.Context, args map[string]any) (any, error) {
		reads = append(reads, args)
		return map[string]any{"balance": balance[args["account"].(string)]}, nil
	})
	for _, amount := range []int{120, 5} {
		_, err := Call(context.Background(), a, "payments.charge", map[string]any{"account": "acct-1", "amount": amount},
			func(ctx context.Context) (int, error) { balance["acct-1"] -= amount; return 1, nil }, state)
		if err != nil {
			t.Fatal(err)
		}
	}
	chk, err := a.Check(context.Background(), "payments.charge", map[string]any{"amount": 1},
		WithStateValue(map[string]any{"balance": 375}))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ContentHash(map[string]any{"balance": 375})
	if chk.StateSHA256 != want || len(reads) != 2 || reads[1]["amount"].(json.Number) != "5" {
		t.Fatal(chk.StateSHA256, reads)
	}
	if _, err := a.Check(context.Background(), "db.read", nil); err != nil {
		t.Fatal(err)
	}
	// the fake verified each signature over the payload naming the state's hash
	var got []string
	for _, tok := range f.order {
		st, _ := json.Marshal(f.checks[tok]["state"])
		got = append(got, string(st))
	}
	if strings.Join(got, " ") != `{"balance":500} {"balance":380} {"balance":375} null` {
		t.Fatal(got)
	}
}

func TestAStateThatCannotBeReadStopsTheCall(t *testing.T) {
	f := newFake(t)
	a := connected(t, f, func(c *Config) { c.FailOpen = true })
	ran := 0
	run := func(ctx context.Context) (int, error) { ran++; return 1, nil }
	down := WithState(func(context.Context, map[string]any) (any, error) {
		return nil, &UnavailableError{Msg: "ledger down"}
	})
	if _, err := Call(context.Background(), a, "payments.charge", nil, run, down); err == nil ||
		!strings.Contains(err.Error(), "reading the call's state") {
		t.Fatal("ran without its state (even with FailOpen):", err)
	}
	for _, bad := range []any{[]int{1, 2}, map[string]any{"blob": strings.Repeat("a", 5000)}, math.NaN()} {
		if _, err := Call(context.Background(), a, "x", nil, run, WithStateValue(bad)); err == nil {
			t.Fatalf("state %v accepted", bad)
		}
	}
	if ran != 0 || len(f.checks) != 0 {
		t.Fatal("nothing must run or reach the server", ran, len(f.checks))
	}
}

func TestChainsDelegationAndBackgroundRecords(t *testing.T) {
	f := newFake(t)
	a := connected(t, f, func(c *Config) { c.RecordMode = RecordBackground })
	read := func(ctx context.Context, i int) {
		if _, err := Call(ctx, a, "db.read", map[string]any{"i": i}, func(ctx context.Context) (int, error) { return i, nil }); err != nil {
			t.Fatal(err)
		}
	}
	read(WithChain(context.Background(), 9), 1)
	read(context.Background(), 2)
	a.Flush()
	if f.checks[f.order[0]]["chain_id"].(json.Number) != "9" || f.checks[f.order[1]]["chain_id"] != nil {
		t.Fatal("chain")
	}
	if len(f.records) != 2 || f.records[0]["output"].(map[string]any)["result"].(json.Number) != "1" {
		t.Fatal("background records in order", f.records)
	}
	res, err := a.Delegate(context.Background(), 7, "summarize", []string{"read"}, []string{"db.read", "db.read"}, 10*time.Minute)
	if err != nil || res["verified"] != true {
		t.Fatal(res, err)
	}
	// it started a chain: bound to its first hop by this agent's signature
	if res["bound"] != true || len(f.binds) != 1 || f.binds[0]["chain_root"] != res["chain_root"] {
		t.Fatal("bind", res, f.binds)
	}
	// a hop in a chain that exists binds nothing
	if _, err := a.Delegate(WithChain(context.Background(), 5), 8, "summarize", []string{"read"}, nil, 0); err != nil ||
		len(f.binds) != 1 {
		t.Fatal("hop in a chain", err, f.binds)
	}
	// a server naming another first hop is refused
	f.chainRoot = strings.Repeat("ab", 32)
	if _, err := a.Delegate(context.Background(), 7, "summarize", []string{"read"}, nil, 0); err == nil ||
		!strings.Contains(err.Error(), "another first hop") || len(f.binds) != 1 {
		t.Fatal("another first hop", err)
	}
}

func TestGatewaySettings(t *testing.T) {
	f := newFake(t)
	a := connected(t, f)
	base, key, _ := LLMGateway(a)
	url, headers, _ := MCPConnection(a)
	if base != f.srv.URL+GatewayPath || key != "pvz_agent_key" || url != f.srv.URL+MCPPath ||
		headers["Authorization"] != "Bearer pvz_agent_key" {
		t.Fatal(base, key, url, headers)
	}
}

func TestStandaloneSignedLogAndTampering(t *testing.T) {
	dir := t.TempDir()
	a, err := New(context.Background(), Config{Name: "solo", IdentityPath: filepath.Join(dir, "solo.json"),
		AllowedTools: []string{"calc.add"}})
	if err != nil || a.Mode() != Standalone {
		t.Fatal(err)
	}
	if v, err := Call(context.Background(), a, "calc.add", map[string]int{"x": 1, "y": 2},
		func(ctx context.Context) (int, error) { return 3, nil }); err != nil || v != 3 {
		t.Fatal(v, err)
	}
	var denied *DeniedError
	if _, err := Call(context.Background(), a, "shell.run", map[string]string{"cmd": "rm -rf /"},
		func(ctx context.Context) (int, error) { return 0, nil }); !errors.As(err, &denied) {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(a.AuditLog().Path)
	if strings.Contains(string(raw), "rm -rf") {
		t.Fatal("content in the log")
	}
	if problems, _ := VerifyAuditLog(a.AuditLog().Path, a.Identity().Keys.PublicKey, ""); len(problems) != 0 {
		t.Fatal(problems)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	edited := strings.Replace(lines[0], `"tool":"calc.add"`, `"tool":"calc.sub"`, 1)
	_ = os.WriteFile(a.AuditLog().Path, []byte(edited+"\n"+lines[1]+"\n"), 0o600)
	problems, _ := VerifyAuditLog(a.AuditLog().Path, a.Identity().Keys.PublicKey, "")
	if len(problems) == 0 || !strings.HasPrefix(problems[0], "line 1") {
		t.Fatal(problems)
	}
}

func TestHybridKeysSignAndVerify(t *testing.T) {
	k, err := GenerateKeys(true)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"a": 1, "s": "é\U0001F600", "f": 1e-7}
	sig, pq, err := k.Sign(payload)
	if err != nil || pq == "" || !verifySignatures(payload, sig, pq, k.PublicKey, k.PQPublicKey) {
		t.Fatal(err)
	}
	payload["a"] = 2
	if verifySignatures(payload, sig, pq, k.PublicKey, k.PQPublicKey) {
		t.Fatal("a changed payload must not verify")
	}
}
