// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package egress

// The state a call depends on, read by this proxy (approval vs state,
// backend/app/pvp/gateway_state.py). For a tool an administrator configured
// for it - an HTTP tool's state_url, an MCP tool's read-only state tool - the
// server answers the plan with "state_needed" and what to read; this proxy
// holds the credential, reads it and asks again with what it read. The
// server checks the call, and takes any approval, in that state.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	stateNeeded = "state_needed"
	// what is read of a state answer at most (the server bounds the state itself)
	maxStateAnswer = 64 << 10
)

// pointerValue resolves an RFC 6901 JSON pointer in doc.
func pointerValue(doc any, ptr string) (any, bool) {
	if ptr == "" {
		return doc, true
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	for _, raw := range strings.Split(ptr[1:], "/") {
		tok := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch v := doc.(type) {
		case map[string]any:
			next, ok := v[tok]
			if !ok {
				return nil, false
			}
			doc = next
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(v) || (len(tok) > 1 && tok[0] == '0') || tok[0] == '+' {
				return nil, false
			}
			doc = v[i]
		default:
			return nil, false
		}
	}
	return doc, true
}

// decodeJSON keeps numbers exactly as sent (the server canonicalizes them).
func decodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// readHTTPState reads an HTTP tool's state: ({"value": ...}, "") or (nil, why).
func (p *Proxy) readHTTPState(ctx context.Context, sr map[string]any) (map[string]any, string) {
	target, _ := sr["url"].(string)
	ptr, _ := sr["pointer"].(string)
	cred, _ := sr["credential"].(map[string]any)
	header, value, ok := p.credentialFor(ctx, cred, target)
	if !ok {
		return nil, "state.credential_missing"
	}
	limit := number(sr["max_bytes"], maxStateAnswer)
	if limit > maxStateAnswer {
		limit = maxStateAnswer
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(number(sr["timeout_seconds"], 30))*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "state.bad_url"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "provenza-egress-proxy")
	if header != "" && value != "" {
		req.Header.Set(header, value)
	}
	resp, err := p.upstream.Do(req)
	if err != nil {
		return nil, "state.unreachable"
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, "state.http_" + strconv.Itoa(resp.StatusCode)
	case int64(len(raw)) > limit:
		return nil, "state.too_large"
	case !strings.Contains(resp.Header.Get("Content-Type"), "json"):
		return nil, "state.not_json"
	}
	doc, err := decodeJSON(raw)
	if err != nil {
		return nil, "state.not_json"
	}
	v, ok := pointerValue(doc, ptr)
	if !ok {
		return nil, "state.pointer_missing"
	}
	return map[string]any{"value": v}, ""
}

// stateOfResult: an MCP state tool's result as the state.
func stateOfResult(result map[string]any) (map[string]any, string) {
	if result == nil || result["isError"] == true {
		return nil, "state.tool_error"
	}
	if sc, ok := result["structuredContent"]; ok {
		return map[string]any{"value": sc}, ""
	}
	content := result["content"]
	if content == nil {
		content = []any{}
	}
	return map[string]any{"value": content}, ""
}

// withState: the plan body again, with what was read (key) or why not (errKey).
func withState(body []byte, key, errKey string, state map[string]any, why string) ([]byte, error) {
	doc, err := decodeJSON(body) // numbers stay exactly as the agent signed them
	if err != nil {
		return nil, err
	}
	m, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("the plan body is not an object")
	}
	if state != nil {
		m[key] = state
	} else {
		m[errKey] = why
	}
	return json.Marshal(m)
}
