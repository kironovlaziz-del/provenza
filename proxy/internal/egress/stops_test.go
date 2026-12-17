// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package egress

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/proxy/internal/canon"
)

// waitFor polls cond for up to 5 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestAStopIsHeldRefusedAndAcknowledgedSigned(t *testing.T) {
	up := newUpstream(t, ok)
	fake, _, front := setup(t, up, func(r *Route, _ *Config) { r.CredentialSource = "none" })
	fake.mu.Lock()
	fake.stops = []map[string]any{{"id": 41, "scope": "agent", "all": false, "agents": []int{5}}}
	fake.stopsTag = "t1"
	fake.mu.Unlock()

	waitFor(t, "the acknowledgement", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.stopAcks) == 1
	})
	fake.mu.Lock()
	ack, pubB64 := fake.stopAcks[0], fake.publicKey
	fake.mu.Unlock()
	st := ack["statement"].(map[string]any)
	for k, want := range map[string]string{"type": stopAckType, "point": "egress_proxy", "org_id": "3",
		"point_id": "1", "stop_id": "41"} {
		if got := fmt.Sprint(st[k]); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	holds := st["holds"].(map[string]any)
	if holds["refuses"] != "agents" || fmt.Sprint(holds["agents"]) != "[5]" {
		t.Fatalf("holds %v", holds)
	}
	msg, err := canon.Bytes(st)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(pubB64)
	sig, _ := base64.StdEncoding.DecodeString(ack["signature"].(string))
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("not signed by the proxy's registered key")
	}

	// the stopped agent's request is refused here, and nothing goes upstream
	resp := send(t, front, "POST", "/stripe/v1/charges", `{"amount":1}`, map[string]string{"X-Agent-Key": agentKey})
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "provenza_stopped") || len(up.got) != 0 {
		t.Fatalf("got %d %s, upstream saw %d", resp.StatusCode, body, len(up.got))
	}

	// an organization-wide stop: every request, before anything is asked
	fake.mu.Lock()
	fake.stops = append(fake.stops, map[string]any{"id": 42, "scope": "all_agents", "all": true, "agents": []int{}})
	fake.stopsTag = "t2"
	checks := fake.checks
	fake.mu.Unlock()
	waitFor(t, "the second acknowledgement", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.stopAcks) == 2
	})
	resp = send(t, front, "POST", "/stripe/v1/charges", `{"amount":1}`, map[string]string{"X-Agent-Key": agentKey})
	if resp.StatusCode != 403 {
		t.Fatalf("got %d under an organization-wide stop", resp.StatusCode)
	}
	fake.mu.Lock()
	if fake.checks != checks {
		t.Error("an organization-wide stop still asked the server")
	}
	if h := fake.stopAcks[1]["statement"].(map[string]any)["holds"].(map[string]any); h["refuses"] != "all" {
		t.Errorf("holds %v", h)
	}
	// is it still stopped? answered over the asker's nonce
	fake.stops[1]["check"] = map[string]any{"id": 9, "nonce": "bm9uY2Utb2YtdGhlLWFza2VyLTEyMzQ1"}
	fake.stopsTag = "t2c"
	fake.mu.Unlock()
	waitFor(t, "the answer to the check", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.stopCheck) == 1
	})
	fake.mu.Lock()
	ans := fake.stopCheck[0]["statement"].(map[string]any)
	if fmt.Sprint(ans["type"], " ", ans["nonce"], " ", ans["check_id"], " ", ans["stop_id"]) !=
		"provenza.stop.attestation bm9uY2Utb2YtdGhlLWFza2VyLTEyMzQ1 9 42" {
		t.Errorf("answer %v", ans)
	}
	cmsg, _ := canon.Bytes(ans)
	csig, _ := base64.StdEncoding.DecodeString(fake.stopCheck[0]["signature"].(string))
	if !ed25519.Verify(pub, cmsg, csig) {
		t.Error("the answer is not signed by the proxy's key")
	}
	// lifted: dropped at the next answer
	fake.stops, fake.stopsTag = []map[string]any{}, "t3"
	fake.mu.Unlock()
	waitFor(t, "the lift", func() bool {
		r := send(t, front, "POST", "/stripe/v1/charges", `{"amount":1}`, map[string]string{"X-Agent-Key": agentKey})
		return r.StatusCode == 201
	})
}
