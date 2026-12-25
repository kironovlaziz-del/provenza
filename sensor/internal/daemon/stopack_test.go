// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/canon"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func TestTheAckKeyIsMadeOnceAndKeptPrivate(t *testing.T) {
	dir := t.TempDir()
	a, err := newStopAcker(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, ackKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", st.Mode().Perm())
	}
	b, err := newStopAcker(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.pub != b.pub {
		t.Fatal("a restart made a new key")
	}
	if err := os.WriteFile(filepath.Join(dir, ackKeyFile), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newStopAcker(dir); err == nil {
		t.Fatal("a broken key file was replaced instead of refused")
	}
}

type ackServer struct {
	mu      sync.Mutex
	keys    []string
	acks    []map[string]any
	sigs    []string
	attests []map[string]any
	code    int // answer to /stop-acks (0: 200)
}

func (s *ackServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/egress-sensor/key":
			var in map[string]string
			_ = json.Unmarshal(body, &in)
			s.keys = append(s.keys, in["public_key"])
			_, _ = w.Write([]byte(`{"sensor_id": 4, "org_id": 9, "key_fingerprint": "SHA256:x"}`))
		case "/api/v1/egress-sensor/stop-acks":
			var in struct {
				Statement map[string]any `json:"statement"`
				Signature string         `json:"signature"`
			}
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.UseNumber()
			if err := dec.Decode(&in); err != nil {
				t.Errorf("ack body: %v", err)
			}
			if s.code != 0 {
				w.WriteHeader(s.code)
				return
			}
			s.acks = append(s.acks, in.Statement)
			s.sigs = append(s.sigs, in.Signature)
			_, _ = w.Write([]byte(`{"status": "acknowledged"}`))
		case "/api/v1/egress-sensor/stop-attestations":
			var in struct {
				Statement map[string]any `json:"statement"`
			}
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.UseNumber()
			_ = dec.Decode(&in)
			s.attests = append(s.attests, in.Statement)
			_, _ = w.Write([]byte(`{"status": "answered"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestAStopIsAcknowledgedSignedWithWhatTheHostHolds(t *testing.T) {
	srv := &ackServer{}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	cl, err := client.New(config.Settings{ProvenzaURL: ts.URL, Key: "pvz_sensor_test"})
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	a, err := newStopAcker(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agent := int64(12)
	now := time.Unix(1_800_000_000, 0)
	d := &Daemon{client: cl, acks: a, contain: newContainment(f.root, t.TempDir(), nil),
		cgWid: map[uint64]uint32{1: 7}, cgRel: map[uint64]string{1: "system.slice/agent.service"},
		clock: func() time.Time { return now }}
	p := &config.Policy{
		Workloads: []config.Workload{
			{ID: 7, AgentID: &agent, Isolated: true, Processes: config.ProcessesKill},
			{ID: 8, Isolated: true}, // another host's
		},
		Stops: []config.Stop{{ID: 31, Workloads: []uint32{8, 7}}},
	}
	d.policy, d.serverPolicy, d.lastPolicyAt = p, p, now
	d.contain.now = d.clock

	d.registerAckKey(context.Background())
	if len(srv.keys) != 1 || srv.keys[0] != a.pub {
		t.Fatalf("registered %v", srv.keys)
	}
	// the containment pass after the policy has not run: nothing yet
	d.ackStops(context.Background())
	if len(srv.acks) != 0 {
		t.Fatal("acknowledged before its processes were stopped")
	}
	d.contain.apply(map[uint32]string{7: config.ProcessesKill}, map[uint32][]string{7: {"system.slice/agent.service"}},
		plainHost)
	d.ackStops(context.Background())
	if len(srv.acks) != 1 {
		t.Fatalf("%d acknowledgements, want 1", len(srv.acks))
	}
	st := srv.acks[0]
	for k, want := range map[string]string{"type": ackType, "point": "egress_sensor", "org_id": "9",
		"point_id": "4", "stop_id": "31", "acknowledged_at": "1800000000"} {
		if got := toString(st[k]); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	holds := st["holds"].(map[string]any)["workloads"].([]any)
	if len(holds) != 1 {
		t.Fatalf("holds %v: only the workload governed here", holds)
	}
	w := holds[0].(map[string]any)
	if toString(w["id"]) != "7" || w["network"] != "isolated" || w["processes"] != heldKilled {
		t.Fatalf("holds %v", w)
	}
	// the signature: over the canonical statement, by the registered key
	msg, err := canon.Bytes(st)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(a.pub)
	sig, _ := base64.StdEncoding.DecodeString(srv.sigs[0])
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("the signature does not verify")
	}

	// once answered, not again; a lifted stop is forgotten
	d.ackStops(context.Background())
	if len(srv.acks) != 1 {
		t.Fatal("answered twice")
	}
	p.Stops = nil
	d.ackStops(context.Background())
	if len(a.done) != 0 {
		t.Fatal("a lifted stop was not forgotten")
	}
}

// A service manager removes a killed service's cgroup within milliseconds,
// before the acknowledgement: it must not read as "nothing ran here".
func TestAKilledServiceWhoseCgroupIsGoneIsStillAcknowledged(t *testing.T) {
	srv := &ackServer{}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	cl, _ := client.New(config.Settings{ProvenzaURL: ts.URL, Key: "pvz_sensor_test"})
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	a, _ := newStopAcker(t.TempDir())
	agent := int64(12)
	now := time.Unix(1_800_000_000, 0)
	d := &Daemon{client: cl, acks: a, contain: newContainment(f.root, t.TempDir(), nil),
		cgWid: map[uint64]uint32{1: 7}, cgRel: map[uint64]string{1: "system.slice/agent.service"},
		clock: func() time.Time { return now }}
	d.contain.now = d.clock
	p := &config.Policy{
		Workloads: []config.Workload{
			{ID: 7, AgentID: &agent, Isolated: true, Processes: config.ProcessesKill},
			{ID: 8, AgentID: &agent, Isolated: true, Processes: config.ProcessesKill}, // another host's
		},
		Stops: []config.Stop{{ID: 31, Workloads: []uint32{7, 8},
			Check: &config.StopCheck{ID: 5, Nonce: "bm9uY2Utb2YtdGhlLWFza2VyLTEyMzQ1"}}},
	}
	d.policy, d.serverPolicy, d.lastPolicyAt = p, p, now
	d.registerAckKey(context.Background())
	d.containPassWith(plainHost)
	if err := os.RemoveAll(filepath.Join(f.root, "system.slice/agent.service")); err != nil {
		t.Fatal(err)
	}
	d.cgWid, d.cgRel = map[uint64]uint32{}, map[uint64]string{}
	d.containPassWith(plainHost)
	d.ackStops(context.Background())
	if len(srv.acks) != 1 || len(srv.attests) != 1 {
		t.Fatalf("%d acknowledgements, %d answers", len(srv.acks), len(srv.attests))
	}
	for _, st := range []map[string]any{srv.acks[0], srv.attests[0]} {
		holds := st["holds"].(map[string]any)["workloads"].([]any)
		if len(holds) != 1 {
			t.Fatalf("holds %v", holds)
		}
		if w := holds[0].(map[string]any); toString(w["id"]) != "7" || w["processes"] != heldKilled || w["network"] != "isolated" {
			t.Fatalf("holds %v", w)
		}
	}
}

func TestARefusedAcknowledgementIsNotRepeated(t *testing.T) {
	srv := &ackServer{code: http.StatusNotFound}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	cl, _ := client.New(config.Settings{ProvenzaURL: ts.URL, Key: "pvz_sensor_test"})
	a, _ := newStopAcker(t.TempDir())
	now := time.Unix(1_800_000_000, 0)
	d := &Daemon{client: cl, acks: a, contain: newContainment(t.TempDir(), "", nil),
		cgWid: map[uint64]uint32{}, cgRel: map[uint64]string{}, clock: func() time.Time { return now }}
	p := &config.Policy{Workloads: []config.Workload{{ID: 8, Isolated: true}},
		Stops: []config.Stop{{ID: 5, Workloads: []uint32{8}}}}
	d.policy, d.serverPolicy, d.lastPolicyAt = p, p, now.Add(-time.Minute)
	d.registerAckKey(context.Background())
	d.ackStops(context.Background())
	if !a.done[5] {
		t.Fatal("a stop the server does not know is asked about again and again")
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case string:
		return x
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func TestACheckIsAnsweredOverItsNonce(t *testing.T) {
	srv := &ackServer{}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	cl, _ := client.New(config.Settings{ProvenzaURL: ts.URL, Key: "pvz_sensor_test"})
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	a, _ := newStopAcker(t.TempDir())
	agent := int64(12)
	now := time.Unix(1_800_000_000, 0)
	d := &Daemon{client: cl, acks: a, contain: newContainment(f.root, t.TempDir(), nil),
		cgWid: map[uint64]uint32{1: 7}, cgRel: map[uint64]string{1: "system.slice/agent.service"},
		clock: func() time.Time { return now }}
	d.contain.now = d.clock
	p := &config.Policy{
		Workloads: []config.Workload{{ID: 7, AgentID: &agent, Isolated: true, Processes: config.ProcessesKill}},
		Stops: []config.Stop{{ID: 31, Workloads: []uint32{7},
			Check: &config.StopCheck{ID: 5, Nonce: "bm9uY2Utb2YtdGhlLWFza2VyLTEyMzQ1"}}},
	}
	d.policy, d.serverPolicy, d.lastPolicyAt = p, p, now
	d.registerAckKey(context.Background())
	d.contain.apply(map[uint32]string{7: config.ProcessesKill}, map[uint32][]string{7: {"system.slice/agent.service"}},
		plainHost)
	d.ackStops(context.Background())
	if len(srv.attests) != 1 {
		t.Fatalf("%d answers, want 1", len(srv.attests))
	}
	st := srv.attests[0]
	for k, want := range map[string]string{"type": attestType, "nonce": "bm9uY2Utb2YtdGhlLWFza2VyLTEyMzQ1",
		"check_id": "5", "stop_id": "31", "point_id": "4", "org_id": "9"} {
		if got := toString(st[k]); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	w := st["holds"].(map[string]any)["workloads"].([]any)[0].(map[string]any)
	if w["processes"] != heldKilled || w["network"] != "isolated" {
		t.Fatalf("holds %v", w)
	}
	d.ackStops(context.Background())
	if len(srv.attests) != 1 {
		t.Fatal("a check answered twice")
	}
	p.Stops[0].Check = nil
	d.ackStops(context.Background())
	if len(a.checked) != 0 {
		t.Fatal("a closed check was not forgotten")
	}
}
