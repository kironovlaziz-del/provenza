// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// Command xlang is the Go side of the cross-language tests
// (backend/tests/test_sdk_go.py), not part of the SDK's API.
//
//	xlang record '{"server":..,"identity":..,"check":{..},"tool":..,"input":{..},"output":{..}}'
//	    load the identity, govern one call under the given (real) check, print the
//	    record body the SDK built and signed - the test sends it to the real server
//	xlang standalone IDENTITY_PATH
//	    write a standalone audit log, print its path and the public key
//	xlang delegate '{"server":..,"identity":..,"to":N}'
//	    delegate to agent N, starting a chain; every request goes out on stdout
//	    as a JSON line and its answer is read from stdin (the test sends it to
//	    the real server); the result is printed last as {"done": ...}
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	provenza "github.com/kironovlaziz-del/provenza/sdk/go"
)

type capture struct {
	check    []byte
	recorded []byte
}

func (c *capture) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := func(body []byte) *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(body)), Request: r}
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/agents/actions/check"):
		return resp(c.check), nil
	case strings.HasSuffix(r.URL.Path, "/agents/actions/record"):
		c.recorded, _ = io.ReadAll(r.Body)
		return resp([]byte(`{"id":1}`)), nil
	}
	return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
}

// bridge sends each request out on stdout and reads the real server's answer from stdin.
type bridge struct{ in *bufio.Reader }

func (b *bridge) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	headers := map[string]string{}
	for k := range r.Header {
		headers[k] = r.Header.Get(k)
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"method": r.Method, "url": r.URL.String(),
		"headers": headers, "body": string(body)}); err != nil {
		return nil, err
	}
	line, err := b.in.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var answer struct {
		Status int
		Body   string
	}
	if err := json.Unmarshal(line, &answer); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: answer.Status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(answer.Body)), Request: r}, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()
	switch os.Args[1] {
	case "record":
		var cfg struct {
			Server, Identity, Tool string
			Check                  json.RawMessage
			Input, Output          map[string]any
		}
		if err := json.Unmarshal([]byte(os.Args[2]), &cfg); err != nil {
			return err
		}
		c := &capture{check: cfg.Check}
		agent, err := provenza.New(ctx, provenza.Config{ServerURL: cfg.Server, IdentityPath: cfg.Identity,
			HTTPClient: &http.Client{Transport: c}})
		if err != nil {
			return err
		}
		if _, err := provenza.Call(ctx, agent, cfg.Tool, cfg.Input, func(context.Context) (map[string]any, error) {
			return cfg.Output, nil
		}); err != nil {
			return err
		}
		_, err = os.Stdout.Write(c.recorded)
		return err
	case "standalone":
		agent, err := provenza.New(ctx, provenza.Config{Name: "go-solo", IdentityPath: os.Args[2]})
		if err != nil {
			return err
		}
		for i := 0; i < 3; i++ {
			if _, err := provenza.Call(ctx, agent, "calc.add", map[string]any{"x": i, "y": 1e-7},
				func(context.Context) (float64, error) { return float64(i) + 1e-7, nil }); err != nil {
				return err
			}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"log": agent.AuditLog().Path,
			"pub": agent.Identity().Keys.PublicKey})
	case "delegate":
		var cfg struct {
			Server, Identity string
			To               int64
		}
		if err := json.Unmarshal([]byte(os.Args[2]), &cfg); err != nil {
			return err
		}
		agent, err := provenza.New(ctx, provenza.Config{ServerURL: cfg.Server, IdentityPath: cfg.Identity,
			HTTPClient: &http.Client{Transport: &bridge{in: bufio.NewReader(os.Stdin)}}})
		if err != nil {
			return err
		}
		out, err := agent.Delegate(ctx, cfg.To, "summarize", []string{"read"}, nil, 0)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"done": out})
	}
	return fmt.Errorf("unknown command %q", os.Args[1])
}
