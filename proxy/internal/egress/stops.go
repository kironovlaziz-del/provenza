// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package egress

// The organization's stops, held here (docs/kill-switch.md, "The stop
// receipt"; backend/app/services/stop_receipt.py). The proxy learns of each
// stop within about a second (GET /egress-proxy/stops, a long poll), refuses
// itself what it covers - every request, or the requests of the agents it
// names - also when it can no longer reach Provenza, and acknowledges it with
// a statement signed by its own key: the server cannot write that statement
// for it. A stop that is lifted is dropped at the next answer.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kironovlaziz-del/provenza/proxy/internal/canon"
)

const (
	stopAckType    = "provenza.stop.ack"
	stopAttestType = "provenza.stop.attestation"
	stopsWait      = 25 // seconds the server may hold GET /stops open
	stopsRetry     = 5 * time.Second
)

type heldStop struct {
	ID     int64   `json:"id"`
	Scope  string  `json:"scope"`
	All    bool    `json:"all"`
	Agents []int64 `json:"agents"`
	// an open "is it still stopped?" question, answered signed over its nonce
	Check *struct {
		ID    int64  `json:"id"`
		Nonce string `json:"nonce"`
	} `json:"check,omitempty"`
}

type stopSet struct {
	mu      sync.RWMutex
	stops   []heldStop
	all     bool
	agents  map[string]bool // by canonical number text, as checks name them
	etag    string
	acked   map[int64]bool
	checked map[int64]bool // checks answered, by check id
	org     int64
	proxy   int64
}

func newStopSet() *stopSet {
	return &stopSet{agents: map[string]bool{}, acked: map[int64]bool{}, checked: map[int64]bool{}}
}

// set replaces what is held with the server's latest answer.
func (s *stopSet) set(stops []heldStop, etag string, org, proxy int64) {
	all, agents, keep, open := false, map[string]bool{}, map[int64]bool{}, map[int64]bool{}
	for _, st := range stops {
		keep[st.ID] = true
		if st.Check != nil {
			open[st.Check.ID] = true
		}
		if st.All {
			all = true
		}
		for _, a := range st.Agents {
			agents[strconv.FormatInt(a, 10)] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops, s.all, s.agents, s.etag, s.org, s.proxy = stops, all, agents, etag, org, proxy
	for id := range s.acked {
		if !keep[id] {
			delete(s.acked, id)
		}
	}
	for id := range s.checked {
		if !open[id] {
			delete(s.checked, id)
		}
	}
}

// refusesAll: an organization-wide stop holds - nothing goes out.
func (s *stopSet) refusesAll() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.all
}

// refuses: why a request of this agent is refused here, or "".
func (s *stopSet) refuses(agentID any) string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.all {
		return "every agent of the organization is stopped"
	}
	if t, err := canon.Text(agentID); err == nil && s.agents[t] {
		return "this agent is stopped"
	}
	return ""
}

// stopsLoop keeps the stops current and acknowledges each new one.
func (p *Proxy) stopsLoop(ctx context.Context) {
	client := &http.Client{Timeout: (stopsWait + 15) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		start := time.Now()
		changed, err := p.fetchStops(ctx, client)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !errors.Is(err, errNoStops) {
				p.log.Warn("provenza proxy: stops", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(stopsRetry):
			}
			continue
		}
		if changed || p.stops.pending() {
			p.ackStops(ctx)
		}
		// an answer at once (a change, or a server that did not hold the request): at most one a second
		if rest := time.Second - time.Since(start); rest > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(rest):
			}
		}
	}
}

var errNoStops = errors.New("the server has no stops endpoint")

// fetchStops: one long poll. changed: a new answer replaced what is held.
func (p *Proxy) fetchStops(ctx context.Context, client *http.Client) (bool, error) {
	p.stops.mu.RLock()
	etag := p.stops.etag
	p.stops.mu.RUnlock()
	path := "/egress-proxy/stops"
	if etag != "" {
		path += "?wait=" + strconv.Itoa(stopsWait)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.srv.base+"/api/v1"+path, nil)
	if err != nil {
		return false, err
	}
	for k, v := range p.srv.asProxy() {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "provenza-egress-proxy")
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", `"`+etag+`"`)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return false, nil
	case resp.StatusCode == http.StatusNotFound:
		return false, errNoStops
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("GET /stops: HTTP %d", resp.StatusCode)
	}
	var out struct {
		OrgID   int64      `json:"org_id"`
		ProxyID int64      `json:"proxy_id"`
		Stops   []heldStop `json:"stops"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&out); err != nil {
		return false, fmt.Errorf("GET /stops: %w", err)
	}
	tag := strings.Trim(resp.Header.Get("ETag"), `"`)
	p.stops.set(out.Stops, tag, out.OrgID, out.ProxyID)
	if len(out.Stops) > 0 {
		p.log.Warn("provenza proxy: stops held", "count", len(out.Stops), "every_request", p.stops.refusesAll())
	}
	return true, nil
}

// pending: a stop not acknowledged yet.
func (s *stopSet) pending() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, st := range s.stops {
		if !s.acked[st.ID] || (st.Check != nil && !s.checked[st.Check.ID]) {
			return true
		}
	}
	return false
}

// ackStops signs and sends an acknowledgement of every stop not answered yet.
func (p *Proxy) ackStops(ctx context.Context) {
	if p.wit == nil {
		return // no key of its own: the server notes it cannot acknowledge
	}
	p.stops.mu.RLock()
	todo, checks := []heldStop{}, []heldStop{}
	for _, st := range p.stops.stops {
		if !p.stops.acked[st.ID] {
			todo = append(todo, st)
		}
		if st.Check != nil && !p.stops.checked[st.Check.ID] {
			checks = append(checks, st)
		}
	}
	org, proxyID := p.stops.org, p.stops.proxy
	p.stops.mu.RUnlock()
	defer p.answerChecks(ctx, checks, org, proxyID)
	for _, st := range todo {
		holds := heldBy(st)
		statement := map[string]any{"type": stopAckType, "v": 1, "org_id": org, "stop_id": st.ID,
			"point": "egress_proxy", "point_id": proxyID, "acknowledged_at": p.now().Unix(), "holds": holds}
		msg, err := canon.Bytes(statement)
		if err != nil {
			p.log.Error("provenza proxy: stop acknowledgement", "stop", st.ID, "err", err)
			continue
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(p.wit.key, msg))
		var answer struct {
			Status string `json:"status"`
		}
		err = p.srv.call(ctx, http.MethodPost, "/egress-proxy/stop-acks",
			map[string]any{"statement": statement, "signature": sig}, p.srv.asProxy(), &answer)
		var se *serverError
		switch {
		case err == nil:
			p.log.Info("provenza proxy: stop acknowledged", "stop", st.ID, "as", answer.Status)
		case errors.As(err, &se) && se.Status >= 400 && se.Status < 500:
			// unknown, not expected of this proxy, or refused: saying it again cannot help
			p.log.Warn("provenza proxy: stop acknowledgement refused", "stop", st.ID, "status", se.Status,
				"detail", fmt.Sprint(se.Detail))
		default:
			p.log.Warn("provenza proxy: stop acknowledgement", "stop", st.ID, "err", err)
			continue
		}
		p.stops.mu.Lock()
		p.stops.acked[st.ID] = true
		p.stops.mu.Unlock()
	}
}

// heldBy: what the proxy does about a stop.
func heldBy(st heldStop) map[string]any {
	if st.All {
		return map[string]any{"refuses": "all"}
	}
	agents := append([]int64(nil), st.Agents...)
	sort.Slice(agents, func(i, j int) bool { return agents[i] < agents[j] })
	return map[string]any{"refuses": "agents", "agents": agents}
}

// answerChecks answers each open check ("is it still stopped?"): what the
// proxy holds now, signed with its own key over the asker's nonce.
func (p *Proxy) answerChecks(ctx context.Context, checks []heldStop, org, proxyID int64) {
	for _, st := range checks {
		statement := map[string]any{"type": stopAttestType, "v": 1, "org_id": org, "stop_id": st.ID,
			"check_id": st.Check.ID, "nonce": st.Check.Nonce, "point": "egress_proxy", "point_id": proxyID,
			"attested_at": p.now().Unix(), "holds": heldBy(st)}
		msg, err := canon.Bytes(statement)
		if err != nil {
			p.log.Error("provenza proxy: stop check answer", "stop", st.ID, "err", err)
			continue
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(p.wit.key, msg))
		err = p.srv.call(ctx, http.MethodPost, "/egress-proxy/stop-attestations",
			map[string]any{"statement": statement, "signature": sig}, p.srv.asProxy(), nil)
		var se *serverError
		switch {
		case err == nil:
			p.log.Info("provenza proxy: stop check answered: still held here", "stop", st.ID, "check", st.Check.ID)
		case errors.As(err, &se) && se.Status >= 400 && se.Status < 500:
			p.log.Warn("provenza proxy: stop check answer refused", "stop", st.ID, "status", se.Status,
				"detail", fmt.Sprint(se.Detail))
		default:
			p.log.Warn("provenza proxy: stop check answer", "stop", st.ID, "err", err)
			continue
		}
		p.stops.mu.Lock()
		p.stops.checked[st.Check.ID] = true
		p.stops.mu.Unlock()
	}
}
