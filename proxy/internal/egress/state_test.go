// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestAJSONPointerPicksThePartThatCounts(t *testing.T) {
	doc, err := decodeJSON([]byte(`{"invoice":{"status":"open","a/b":1,"lines":[{"n":12345678901234567890}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for ptr, want := range map[string]string{
		"":                   `{"invoice":{"a/b":1,"lines":[{"n":12345678901234567890}],"status":"open"}}`,
		"/invoice/status":    `"open"`,
		"/invoice/a~1b":      `1`,
		"/invoice/lines/0/n": `12345678901234567890`,
	} {
		v, ok := pointerValue(doc, ptr)
		got, _ := json.Marshal(v)
		if !ok || string(got) != want {
			t.Fatalf("%q: %s %v, want %s", ptr, got, ok, want)
		}
	}
	for _, ptr := range []string{"/invoice/missing", "/invoice/lines/1", "/invoice/lines/01", "invoice", "/invoice/status/x"} {
		if _, ok := pointerValue(doc, ptr); ok {
			t.Fatalf("%q resolved", ptr)
		}
	}
}

func TestTheStateGoesBackWithTheAgentsNumbersUnchanged(t *testing.T) {
	body := []byte(`{"agent_id":5,"input":{"amount":12345678901234567890,"rate":0.1}}`)
	out, err := withState(body, "proxy_state", "proxy_state_error", map[string]any{"value": "open"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"agent_id":5,"input":{"amount":12345678901234567890,"rate":0.1},"proxy_state":{"value":"open"}}` {
		t.Fatalf("%s", out)
	}
	out, _ = withState(body, "proxy_state", "proxy_state_error", nil, "state.http_404")
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if m["proxy_state_error"] != "state.http_404" || m["proxy_state"] != nil {
		t.Fatalf("%s", out)
	}
}

func TestAnMCPStateToolsResultIsTheState(t *testing.T) {
	if s, why := stateOfResult(map[string]any{"structuredContent": map[string]any{"status": "open"},
		"content": []any{"x"}}); why != "" || s["value"].(map[string]any)["status"] != "open" {
		t.Fatalf("%v %s", s, why)
	}
	if s, why := stateOfResult(map[string]any{"content": []any{map[string]any{"type": "text", "text": "open"}}}); why != "" ||
		len(s["value"].([]any)) != 1 {
		t.Fatalf("%v %s", s, why)
	}
	if _, why := stateOfResult(map[string]any{"isError": true}); why != "state.tool_error" {
		t.Fatal(why)
	}
}

// The server asks for the state first; the proxy reads it with the tool's
// sealed credential and asks again with what it read.
func TestTheProxyReadsTheStateTheServerAsksFor(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"customer":{"tier":"silver","seen":3}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	fake, _, front := setup(t, up, nil)
	allowed := toolPlan(up, fake, "allowed")
	var asked []map[string]any
	fake.mu.Lock()
	fake.plans = map[string]func(map[string]any) map[string]any{"http-tools": func(body map[string]any) map[string]any {
		asked = append(asked, body)
		if _, read := body["proxy_state"]; !read {
			if _, failed := body["proxy_state_error"]; !failed {
				return map[string]any{"decision": stateNeeded, "state_request": map[string]any{
					"kind": "http", "url": up.srv.URL + "/customers/c%2F42", "pointer": "/customer/tier",
					"timeout_seconds": 5, "max_bytes": 1000,
					"credential": map[string]any{"object": "http_tool", "id": 4, "source": "sealed", "header": "Authorization"}}}
			}
		}
		return allowed(body)
	}}
	fake.sealed = []sealedObject{{object: "http_tool", id: 4, upstream: origin(up.srv.URL), value: "Bearer crm"}}
	fake.mu.Unlock()

	out := callTool(t, front.URL, `{"agent_id":5,"tool_name":"crm.set_tier","input":{"id":"c/42","tier":"gold"},
		"nonce":"n0123456789abcdef","issued_at":1,"signature":"sig"}`)
	if out["decision"] != "allowed" {
		t.Fatalf("answer %v", out)
	}
	if len(asked) != 2 {
		t.Fatalf("asked %d times", len(asked))
	}
	if st, _ := asked[1]["proxy_state"].(map[string]any); st == nil || st["value"] != "silver" {
		t.Fatalf("second plan %v", asked[1])
	}
	read := up.got[0]
	if read.Method != http.MethodGet || read.URL.EscapedPath() != "/customers/c%2F42" ||
		read.Header.Get("Authorization") != "Bearer crm" {
		t.Fatalf("state read %s %s %v", read.Method, read.URL, read.Header)
	}
	if up.got[1].Method != "PATCH" {
		t.Fatalf("call %s", up.got[1].Method)
	}
}

func TestAStateThatCannotBeReadIsReportedNotGuessed(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	fake, _, front := setup(t, up, nil)
	var asked []map[string]any
	fake.mu.Lock()
	fake.plans = map[string]func(map[string]any) map[string]any{"http-tools": func(body map[string]any) map[string]any {
		asked = append(asked, body)
		if len(asked) == 1 {
			return map[string]any{"decision": stateNeeded, "state_request": map[string]any{
				"kind": "http", "url": up.srv.URL + "/customers/1", "pointer": "",
				"credential": map[string]any{"source": "none"}}}
		}
		return map[string]any{"decision": "denied", "reason": "state unreadable", "action_id": 9}
	}}
	fake.mu.Unlock()
	out := callTool(t, front.URL, `{"agent_id":5,"tool_name":"crm.set_tier","input":{"id":1},"nonce":"n0123456789abcdef",
		"issued_at":1,"signature":"s"}`)
	if out["decision"] != "denied" || len(asked) != 2 || asked[1]["proxy_state_error"] != "state.http_404" {
		t.Fatalf("answer %v, asked %v", out, asked)
	}
	if len(up.got) != 1 || up.got[0].Method != http.MethodGet {
		t.Fatalf("upstream %d", len(up.got))
	}
}
