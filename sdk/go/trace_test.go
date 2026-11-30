// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package provenza

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// The caller's trace context goes with every request to Provenza when
// Config.TraceContext gives one: only a valid W3C traceparent, and a hook
// that fails never fails a request.

const testTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

type spanKey struct{}

type seenHeaders struct {
	mu  sync.Mutex
	all []http.Header
}

func (s *seenHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.all = append(s.all, r.Header.Clone())
	s.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

func (s *seenHeaders) governed() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []http.Header
	for _, h := range s.all {
		if h.Get("X-Agent-Key") != "" {
			out = append(out, h)
		}
	}
	return out
}

func tracing(seen *seenHeaders, hook func(context.Context) string) func(*Config) {
	return func(c *Config) {
		c.HTTPClient = &http.Client{Transport: seen}
		c.TraceContext = hook
	}
}

func fromCtx(ctx context.Context) string {
	tp, _ := ctx.Value(spanKey{}).(string)
	return tp
}

func TestTheCallersTraceGoesWithEachRequest(t *testing.T) {
	f := newFake(t)
	seen := &seenHeaders{}
	a := connected(t, f, tracing(seen, fromCtx))
	ctx := context.WithValue(context.Background(), spanKey{}, testTraceparent)
	if _, err := Call(ctx, a, "db.read", query{Query: "select 1"},
		func(ctx context.Context) (int, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	got := seen.governed()
	if len(got) < 2 {
		t.Fatalf("the check and the record: %d requests", len(got))
	}
	for _, h := range got {
		if h.Get("Traceparent") != testTraceparent || h.Get("Tracestate") != "" {
			t.Fatalf("headers %v", h)
		}
	}

	seen.all = nil
	if _, err := Call(context.Background(), a, "db.read", query{Query: "select 2"},
		func(ctx context.Context) (int, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	for _, h := range seen.governed() {
		if h.Get("Traceparent") != "" {
			t.Fatal("no span: no traceparent")
		}
	}
}

func TestBackgroundRecordsKeepTheTrace(t *testing.T) {
	f := newFake(t)
	seen := &seenHeaders{}
	a := connected(t, f, tracing(seen, fromCtx), func(c *Config) { c.RecordMode = RecordBackground })
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), spanKey{}, testTraceparent))
	if _, err := Call(ctx, a, "db.read", query{Query: "select 1"},
		func(ctx context.Context) (int, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	cancel()
	a.Flush()
	got := seen.governed()
	if len(got) < 2 || got[len(got)-1].Get("Traceparent") != testTraceparent {
		t.Fatalf("the background record lost the trace: %v", got)
	}
}

func TestOnlyAValidTraceparentIsSent(t *testing.T) {
	for _, bad := range []string{
		"", "garbage", strings.ToUpper(testTraceparent), "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		testTraceparent + "-extra", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1",
	} {
		c := &client{traceContext: func(context.Context) string { return bad }}
		if got := c.traceparent(context.Background()); got != "" {
			t.Errorf("%q sent as %q", bad, got)
		}
	}
	c := &client{traceContext: func(context.Context) string { return " " + testTraceparent + " " }}
	if c.traceparent(context.Background()) != testTraceparent {
		t.Error("surrounding spaces")
	}
	c = &client{traceContext: func(context.Context) string { panic("broken hook") }}
	if c.traceparent(context.Background()) != "" {
		t.Error("a panicking hook")
	}
	if (&client{}).traceparent(context.Background()) != "" {
		t.Error("no hook")
	}
}

func TestAPanickingHookNeverFailsACall(t *testing.T) {
	f := newFake(t)
	seen := &seenHeaders{}
	a := connected(t, f, tracing(seen, func(context.Context) string { panic("broken hook") }))
	if _, err := Call(context.Background(), a, "db.read", query{Query: "select 1"},
		func(ctx context.Context) (int, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
}
