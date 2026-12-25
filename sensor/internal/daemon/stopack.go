// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// Acknowledging a stop (docs/kill-switch.md, "The stop receipt";
// backend/app/services/stop_receipt.py). The sensor has a key of its own,
// generated here on first start and never sent anywhere (state_dir/
// sensor-ed25519.key); its public half is registered with Provenza once,
// and the signed policy's manifest lists its fingerprint. For each stop in
// its policy (`stops`) the sensor says, signed with that key, what it holds:
// each covered workload it governs on this host, whether its network is cut
// and what became of its processes. The server cannot write that statement
// for it.
//
// A stop is acknowledged once the policy that carries it is applied and the
// containment pass after it has run, so the statement says what is true on
// the host, not what is about to be. A workload whose processes are still
// being stopped holds the acknowledgement back for at most ackSettle.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/canon"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

const (
	ackKeyFile = "sensor-ed25519.key"
	ackType    = "provenza.stop.ack"
	attestType = "provenza.stop.attestation"
	ackEvery   = 10 * time.Second
	// how long a workload's processes may still be on their way to frozen
	// or killed before the sensor acknowledges what it holds anyway
	ackSettle = 20 * time.Second
)

// What a stop left of a covered workload's processes (holds.workloads[].processes).
const (
	heldKilled     = "killed"
	heldFrozen     = "frozen"
	heldNotStopped = "not_stopped" // refused (a slice, Provenza's own service...), failed, or governed by user
	heldNotTouched = "not_touched" // not an agent's workload: only its network is cut
)

type stopAcker struct {
	key  ed25519.PrivateKey
	pub  string // base64
	kick chan struct{}

	mu         sync.Mutex
	sensorID   int
	orgID      int
	registered bool
	refused    bool           // another key is registered for this sensor: it cannot acknowledge
	done       map[int64]bool // stops answered (the server keeps the rest: answering again is harmless)
	checked    map[int64]bool // checks ("is it still stopped?") answered, by check id
}

// loadAckKey reads the sensor's own key, or makes it on first start (0600).
func loadAckKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, ackKeyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: not an Ed25519 seed", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func newStopAcker(dir string) (*stopAcker, error) {
	key, err := loadAckKey(dir)
	if err != nil {
		return nil, err
	}
	return &stopAcker{key: key, pub: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		kick: make(chan struct{}, 1), done: map[int64]bool{}, checked: map[int64]bool{}}, nil
}

func (a *stopAcker) nudge() {
	if a == nil {
		return
	}
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// ackLoop registers the key, then answers each stop of the policy.
func (d *Daemon) ackLoop(ctx context.Context) {
	a := d.acks
	if a == nil {
		return
	}
	for {
		a.mu.Lock()
		registered, refused := a.registered, a.refused
		a.mu.Unlock()
		if !registered && !refused {
			d.registerAckKey(ctx)
		} else if registered {
			d.ackStops(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-a.kick:
		case <-time.After(ackEvery):
		}
	}
}

func (d *Daemon) registerAckKey(ctx context.Context) {
	a := d.acks
	reg, err := d.client.RegisterKey(ctx, a.pub)
	var he *client.HTTPError
	switch {
	case err == nil:
		a.mu.Lock()
		a.registered, a.sensorID, a.orgID = true, reg.SensorID, reg.OrgID
		a.mu.Unlock()
		slog.Info("sensor key registered: it signs that a stop reached this host", "fingerprint",
			reg.KeyFingerprint)
		a.nudge()
	case errors.As(err, &he) && he.Status == http.StatusConflict:
		a.mu.Lock()
		a.refused = true
		a.mu.Unlock()
		slog.Error("another key is registered for this sensor: it cannot acknowledge stops; enroll it again " +
			"to give it a new identity (docs/kill-switch.md)")
	case errors.As(err, &he) && he.Status == http.StatusNotFound:
		// a control plane without stop receipts: ask again later
	case ctx.Err() == nil:
		slog.Warn("sensor key registration", "err", err)
	}
}

// ackStops answers every stop of the policy not answered yet.
func (d *Daemon) ackStops(ctx context.Context) {
	a := d.acks
	d.mu.Lock()
	server, eff := d.serverPolicy, d.policy
	applied := d.lastPolicyAt
	governed := map[uint32]bool{}
	for id, wid := range d.cgWid {
		if _, ok := d.cgRel[id]; ok {
			governed[wid] = true
		}
	}
	d.mu.Unlock()
	if server == nil || eff == nil {
		return
	}
	if len(server.Stops) == 0 {
		a.mu.Lock()
		clear(a.done) // every stop lifted
		clear(a.checked)
		a.mu.Unlock()
		return
	}
	defer d.answerChecks(ctx, server, eff, governed)
	settled := d.now().Sub(applied) >= ackSettle
	if !d.contain.passedSince(applied) && !settled {
		return // the containment pass after this policy has not run yet: it nudges us when it has
	}
	for _, st := range server.Stops {
		a.mu.Lock()
		done, sensorID, orgID := a.done[st.ID], a.sensorID, a.orgID
		a.mu.Unlock()
		if done {
			continue
		}
		holds, ready := d.stopHolds(st, eff, governed)
		if !ready && !settled {
			continue // processes still on their way: the next pass says what became of them
		}
		statement := map[string]any{"type": ackType, "v": 1, "org_id": orgID, "stop_id": st.ID,
			"point": "egress_sensor", "point_id": sensorID, "acknowledged_at": d.now().Unix(),
			"holds": map[string]any{"workloads": holds}}
		msg, err := canon.Bytes(statement)
		if err != nil {
			slog.Error("stop acknowledgement", "stop", st.ID, "err", err)
			continue
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.key, msg))
		status, err := d.client.StopAck(ctx, statement, sig)
		var he *client.HTTPError
		switch {
		case err == nil:
			slog.Info("stop acknowledged", "stop", st.ID, "as", status, "workloads", len(holds))
		case errors.As(err, &he) && client.IsPermanent(err):
			// an unknown stop, one this sensor is not expected for, or refused: saying it again cannot help
			slog.Warn("stop acknowledgement refused", "stop", st.ID, "status", he.Status)
		default:
			if ctx.Err() == nil {
				slog.Warn("stop acknowledgement", "stop", st.ID, "err", err)
			}
			continue
		}
		a.mu.Lock()
		a.done[st.ID] = true
		a.mu.Unlock()
	}
	// forget stops no longer in the policy (lifted)
	keep := map[int64]bool{}
	for _, st := range server.Stops {
		keep[st.ID] = true
	}
	a.mu.Lock()
	for id := range a.done {
		if !keep[id] {
			delete(a.done, id)
		}
	}
	a.mu.Unlock()
}

// stopHolds: what the sensor holds for the stop's workloads that it governs
// on this host, or whose processes it killed here for the stop; ready is
// false while a workload's processes are still being stopped.
func (d *Daemon) stopHolds(st config.Stop, eff *config.Policy, governed map[uint32]bool) ([]any, bool) {
	byID := map[uint32]config.Workload{}
	for _, w := range eff.Workloads {
		byID[w.ID] = w
	}
	ids := append([]uint32(nil), st.Workloads...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := []any{}
	ready := true
	for _, wid := range ids {
		w, ok := byID[wid]
		if !ok {
			continue
		}
		byUser := len(w.RunAsUsers) > 0 && d.hasUser(w.RunAsUsers)
		held := ""
		if w.AgentID != nil {
			held = d.contain.held(wid)
		}
		// killed, its cgroup may be gone before this is said: it was here
		if !governed[wid] && !byUser && held == "" {
			continue // not on this host
		}
		network := "open"
		if w.Isolated {
			network = "isolated"
		}
		processes := heldNotTouched
		if w.AgentID != nil {
			switch {
			case held != "":
				processes = held
			case !governed[wid]:
				processes = heldNotStopped // governed by user only: no cgroup to stop
			default:
				processes, ready = heldNotStopped, false
			}
		}
		out = append(out, map[string]any{"id": wid, "network": network, "processes": processes})
	}
	return out, ready
}

// hasUser: one of the users exists on this host.
func (d *Daemon) hasUser(names []string) bool {
	for _, n := range names {
		if _, err := lookupUID(n); err == nil {
			return true
		}
	}
	return false
}

// answerChecks answers each open check of a stop ("is it still stopped?"):
// what the sensor holds now, signed over the asker's nonce. The answer says
// what is true at this moment - a check does not wait for a pass to settle.
func (d *Daemon) answerChecks(ctx context.Context, server, eff *config.Policy, governed map[uint32]bool) {
	a := d.acks
	open := map[int64]bool{}
	for _, st := range server.Stops {
		if st.Check == nil {
			continue
		}
		open[st.Check.ID] = true
		a.mu.Lock()
		done, sensorID, orgID := a.checked[st.Check.ID], a.sensorID, a.orgID
		a.mu.Unlock()
		if done {
			continue
		}
		holds, _ := d.stopHolds(st, eff, governed)
		statement := map[string]any{"type": attestType, "v": 1, "org_id": orgID, "stop_id": st.ID,
			"check_id": st.Check.ID, "nonce": st.Check.Nonce, "point": "egress_sensor", "point_id": sensorID,
			"attested_at": d.now().Unix(), "holds": map[string]any{"workloads": holds}}
		msg, err := canon.Bytes(statement)
		if err != nil {
			slog.Error("stop check answer", "stop", st.ID, "err", err)
			continue
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.key, msg))
		_, err = d.client.StopAttest(ctx, statement, sig)
		var he *client.HTTPError
		switch {
		case err == nil:
			slog.Info("stop check answered: still held here", "stop", st.ID, "check", st.Check.ID)
		case errors.As(err, &he) && client.IsPermanent(err):
			slog.Warn("stop check answer refused", "stop", st.ID, "check", st.Check.ID, "status", he.Status)
		default:
			if ctx.Err() == nil {
				slog.Warn("stop check answer", "stop", st.ID, "err", err)
			}
			continue
		}
		a.mu.Lock()
		a.checked[st.Check.ID] = true
		a.mu.Unlock()
	}
	a.mu.Lock()
	for id := range a.checked {
		if !open[id] {
			delete(a.checked, id)
		}
	}
	a.mu.Unlock()
}
