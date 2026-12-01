// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testKey = "pvz_sensor_0123456789abcdef"

// tmpFile writes content into a fresh temp dir and returns the file's path.
func tmpFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	s := Defaults()
	if s.KeyFile != "/etc/provenza-sensor/key" || s.CgroupRoot != "/sys/fs/cgroup" ||
		s.PinDir != "/sys/fs/bpf/provenza" || s.StateDir != "/var/lib/provenza-sensor" ||
		s.RunSocket != "/run/provenza-sensor/run.sock" || s.RunGroup != "provenza" ||
		s.SigningPublicKeyFile != "/etc/provenza-sensor/signing-key.pub" ||
		s.SensorIDFile != "/etc/provenza-sensor/sensor-id" {
		t.Fatalf("unexpected defaults: %+v", s)
	}
	if s.ProvenzaURL != "" || s.AttachCgroup != "" || s.CAFile != "" || s.Key != "" ||
		s.RingBytes != 0 || s.Policy.Pin != "" || len(s.ProxyBinaries) != 0 || len(s.ProxyUsers) != 0 {
		t.Fatalf("defaults that must stay empty: %+v", s)
	}
}

func TestLoad(t *testing.T) {
	t.Setenv("PROVENZA_URL", "")
	t.Setenv("PROVENZA_SENSOR_KEY", "")

	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("want an error for a missing settings file")
	}

	// a settings file with the sensor's key next to it; defaults fill the rest
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, []byte("  "+testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := tmpFile(t, "sensor.json", `{
                "provenza_url": "https://provenza.example.com",
                "key_file": "`+keyPath+`",
                "attach_cgroup": "/sys/fs/cgroup/pvz",
                "ring_bytes": 8388608,
                "policy": {"pin": "tofu"},
                "proxy_binaries": ["`+strings.Repeat("ab", 32)+`"]
        }`)
	s, err := Load(settings)
	if err != nil {
		t.Fatal(err)
	}
	if s.ProvenzaURL != "https://provenza.example.com" || s.Key != testKey || s.KeyFile != keyPath {
		t.Fatalf("url/key: %q %q %q", s.ProvenzaURL, s.Key, s.KeyFile)
	}
	if s.AttachCgroup != "/sys/fs/cgroup/pvz" || s.RingBytes != 8388608 || s.Policy.Pin != "tofu" {
		t.Fatalf("file values: %+v", s)
	}
	if s.CgroupRoot != "/sys/fs/cgroup" || s.StateDir != "/var/lib/provenza-sensor" || s.RunGroup != "provenza" {
		t.Fatalf("unset fields keep their defaults: %+v", s)
	}
	// the key file's surrounding whitespace is trimmed
	if s.Key != strings.TrimSpace(s.Key) {
		t.Fatalf("the key is not trimmed: %q", s.Key)
	}

	// the attach cgroup falls back to the cgroup root
	settings = tmpFile(t, "sensor.json", `{"provenza_url": "https://p.test", "key_file": "`+keyPath+`"}`)
	if s, err = Load(settings); err != nil || s.AttachCgroup != s.CgroupRoot {
		t.Fatalf("attach_cgroup: %q %v", s.AttachCgroup, err)
	}

	// PROVENZA_URL and PROVENZA_SENSOR_KEY override the file
	t.Setenv("PROVENZA_URL", "http://localhost:8000")
	t.Setenv("PROVENZA_SENSOR_KEY", "  pvz_sensor_from-env  ")
	if s, err = Load(settings); err != nil {
		t.Fatal(err)
	}
	if s.ProvenzaURL != "http://localhost:8000" || s.Key != "pvz_sensor_from-env" {
		t.Fatalf("env overrides: %q %q", s.ProvenzaURL, s.Key)
	}

	// unknown fields are refused (DisallowUnknownFields)
	t.Setenv("PROVENZA_URL", "")
	t.Setenv("PROVENZA_SENSOR_KEY", "")
	settings = tmpFile(t, "sensor.json", `{"provenza_url": "https://p.test", "a_field_the_sensor_does_not_know": 1}`)
	if _, err = Load(settings); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("an unknown field: %v", err)
	}
	if _, err = Load(tmpFile(t, "sensor.json", `{"provenza_url": `)); err == nil {
		t.Fatal("want an error for malformed JSON")
	}

	// without an env key, the key file is required
	settings = tmpFile(t, "sensor.json", `{"provenza_url": "https://p.test", "key_file": "`+filepath.Join(dir, "absent")+`"}`)
	if _, err = Load(settings); err == nil || !strings.Contains(err.Error(), "sensor key") {
		t.Fatalf("a missing key file: %v", err)
	}

	// a key without the pvz_sensor_ prefix fails validation
	t.Setenv("PROVENZA_URL", "http://localhost:8000")
	t.Setenv("PROVENZA_SENSOR_KEY", "not-a-provenza-key")
	if _, err = Load(""); err == nil || !strings.Contains(err.Error(), "pvz_sensor_") {
		t.Fatalf("a malformed key: %v", err)
	}

	// an empty path is fine: just the defaults and the environment
	t.Setenv("PROVENZA_URL", "https://p.test")
	t.Setenv("PROVENZA_SENSOR_KEY", testKey)
	if s, err = Load(""); err != nil || s.KeyFile != "/etc/provenza-sensor/key" || s.Key != testKey {
		t.Fatalf("no file: %q %q %v", s.KeyFile, s.Key, err)
	}
}

func TestLoadValidate(t *testing.T) {
	t.Setenv("PROVENZA_URL", "")
	t.Setenv("PROVENZA_SENSOR_KEY", testKey)
	pin := strings.Repeat("ab", 32)

	for _, c := range []struct {
		name    string
		url     string
		extra   string
		wantErr string
	}{
		{"https", "https://provenza.example.com", "", ""},
		{"http on localhost", "http://localhost:8000", "", ""},
		{"http on 127.x", "http://127.0.0.1:8080", "", ""},
		{"http on ::1", "http://[::1]:8080", "", ""},
		{"no url", "", "", "an http(s) URL is required"},
		{"not a url", "p.test", "", "an http(s) URL is required"},
		{"a url the parser refuses", "http://a b", "", "an http(s) URL is required"},
		{"http elsewhere", "http://provenza.example.com", "", "https is required"},
		{"a tofu pin", "https://p.test", `"policy": {"pin": "tofu"}`, ""},
		{"a pinned manifest", "https://p.test", `"policy": {"pin": "` + pin + `"}`, ""},
		{"an uppercase pin", "https://p.test", `"policy": {"pin": "` + strings.Repeat("AB", 32) + `"}`, "policy.pin"},
		{"a short pin", "https://p.test", `"policy": {"pin": "deadbeef"}`, "policy.pin"},
		{"a bad proxy binary", "https://p.test", `"proxy_binaries": ["xyz"]`, "proxy_binaries"},
		{"a bad proxy config", "https://p.test", `"proxy_configs": ["` + strings.Repeat("g", 64) + `"]`, "proxy_configs"},
		{"good hashes", "https://p.test", `"proxy_binaries": ["` + pin + `"], "proxy_configs": ["` + pin + `"]`, ""},
	} {
		settings := `{"provenza_url": "` + c.url + `"`
		if c.extra != "" {
			settings += ", " + c.extra
		}
		settings += "}"
		_, err := Load(tmpFile(t, "sensor.json", settings))
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: %v, want an error mentioning %q", c.name, err, c.wantErr)
		}
	}
}

func TestLoadClient(t *testing.T) {
	if _, err := LoadClient(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("want an error for a missing settings file")
	}

	// the client needs no key: an unreadable key_file is not an error here
	dir := t.TempDir()
	settings := tmpFile(t, "sensor.json", `{
                "provenza_url": "https://provenza.example.com",
                "key_file": "`+filepath.Join(dir, "unreadable")+`",
                "attach_cgroup": "/sys/fs/cgroup/pvz",
                "run_socket": "/run/provenza-sensor/other.sock",
                "run_group": "proxy"
        }`)
	s, err := LoadClient(settings)
	if err != nil {
		t.Fatal(err)
	}
	if s.Key != "" || s.RunSocket != "/run/provenza-sensor/other.sock" || s.RunGroup != "proxy" {
		t.Fatalf("the client's settings: %+v", s)
	}
	if s.AttachCgroup != "/sys/fs/cgroup/pvz" {
		t.Fatalf("attach_cgroup: %q", s.AttachCgroup)
	}

	// the attach cgroup falls back to the cgroup root
	if s, err = LoadClient(tmpFile(t, "sensor.json", `{"cgroup_root": "/cg"}`)); err != nil || s.AttachCgroup != "/cg" {
		t.Fatalf("attach_cgroup: %q %v", s.AttachCgroup, err)
	}
	// an empty path: just the defaults
	if s, err = LoadClient(""); err != nil || s.RunSocket != "/run/provenza-sensor/run.sock" {
		t.Fatalf("no file: %+v %v", s, err)
	}
	// unknown fields are refused here too
	if _, err = LoadClient(tmpFile(t, "sensor.json", `{"no_such_setting": 1}`)); err == nil ||
		!strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("an unknown field: %v", err)
	}
}

func TestIsSHA256(t *testing.T) {
	for _, c := range []struct {
		s    string
		want bool
	}{
		{strings.Repeat("0123456789abcdef", 4), true},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("f", 64), true},
		{strings.Repeat("a", 63), false},
		{strings.Repeat("a", 65), false},
		{strings.Repeat("A", 64), false},
		{strings.Repeat("g", 64), false},
		{strings.Repeat("a", 32) + strings.Repeat("G", 32), false},
		{"", false},
	} {
		if got := IsSHA256(c.s); got != c.want {
			t.Errorf("IsSHA256(%q) = %v", c.s, got)
		}
	}
}

func TestRulePath(t *testing.T) {
	for _, c := range []struct {
		p    string
		want bool
	}{
		{"/", true},
		{"/a", true},
		{"/a/b/c.txt", true},
		{"", false},
		{"a", false},
		{"a/b", false},
		{"./a", false},
		{"//a", false},
		{"/a/", false},
		{"/a//b", false},
		{"/a/./b", false},
		{"/a/../b", false},
		{"/..", false},
		{"/a\x00b", false},
		{"/" + strings.Repeat("a", 4095), true},
		{"/" + strings.Repeat("a", 4096), false},
	} {
		if got := RulePath(c.p); got != c.want {
			t.Errorf("RulePath(%q) = %v", c.p, got)
		}
	}
}

// manyPaths returns n valid rule paths.
func manyPaths(n int) []string {
	paths := make([]string, n)
	for i := range paths {
		paths[i] = "/run/w" + strconv.Itoa(i)
	}
	return paths
}

func validPolicy() Policy {
	return Policy{Schema: SchemaVersion, Version: "v1", RefreshSeconds: 60, HeartbeatSeconds: 30,
		Workloads: []Workload{
			{ID: 1, Name: "agent-a", CgroupPatterns: []string{"pvz/agent-*"}, RunAsUsers: []string{"agent"},
				EgressAllow: []Allow{{Dest: "api.openai.com", Ports: []int{443}, Protocols: []string{"tcp"}}},
				DNS:         "listed", Mode: "enforce", FilesMode: "observe",
				WriteAllow: []string{"/var/tmp"}, ExecAllow: []string{"/usr/bin/curl"}},
		}}
}

func TestPolicyCheck(t *testing.T) {
	if err := (&Policy{Schema: SchemaVersion}).Check(); err != nil {
		t.Fatalf("a policy with no workloads: %v", err)
	}
	if err := (&Policy{}).Check(); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("a policy of another schema: %v", err)
	}
	p := validPolicy()
	if err := p.Check(); err != nil {
		t.Fatalf("a valid policy: %v", err)
	}

	for _, c := range []struct {
		name    string
		mutate  func(*Policy)
		wantErr string
	}{
		{"a zero id", func(p *Policy) { p.Workloads[0].ID = 0 }, "missing or repeated"},
		{"a repeated id", func(p *Policy) { p.Workloads = append(p.Workloads, Workload{ID: 1, Mode: "enforce", DNS: "any"}) },
			"missing or repeated"},
		{"a reserved id", func(p *Policy) { p.Workloads[0].ID = ReservedWorkloads }, "reserved"},
		{"an unknown mode", func(p *Policy) { p.Workloads[0].Mode = "watch" }, "unknown mode"},
		{"an unknown dns", func(p *Policy) { p.Workloads[0].DNS = "wild" }, "unknown dns"},
		{"an unknown processes", func(p *Policy) { p.Workloads[0].Processes = "pause" }, "unknown processes"},
		{"an unknown files mode", func(p *Policy) { p.Workloads[0].FilesMode = "audit" }, "files or exec mode"},
		{"an unknown exec mode", func(p *Policy) { p.Workloads[0].ExecMode = "audit" }, "files or exec mode"},
		{"too many write paths", func(p *Policy) { p.Workloads[0].WriteAllow = manyPaths(MaxRulePaths + 1) }, "more than"},
		{"too many exec paths", func(p *Policy) { p.Workloads[0].ExecAllow = manyPaths(MaxRulePaths + 1) }, "more than"},
		{"a relative write path", func(p *Policy) { p.Workloads[0].WriteAllow = []string{"var/tmp"} }, "absolute, clean"},
		{"an unclean write path", func(p *Policy) { p.Workloads[0].WriteAllow = []string{"/var//tmp"} }, "absolute, clean"},
		{"a relative exec path", func(p *Policy) { p.Workloads[0].ExecAllow = []string{"usr/bin/x"} }, "absolute, clean"},
		{"a nul in a path", func(p *Policy) { p.Workloads[0].WriteAllow = []string{"/var/\x00tmp"} }, "absolute, clean"},
		{"observe mode", func(p *Policy) { p.Workloads[0].Mode = "observe" }, ""},
		{"alert mode", func(p *Policy) { p.Workloads[0].Mode = "alert" }, ""},
		{"dns off and any", func(p *Policy) { p.Workloads[0].DNS = "off"; p.Workloads[0].Mode = "alert" }, ""},
		{"processes freeze and kill", func(p *Policy) {
			p.Workloads[0].Processes = "freeze"
			p.Workloads = append(p.Workloads, Workload{ID: 2, Mode: "enforce", DNS: "off", Processes: "kill"})
		}, ""},
		{"rules off and enforce", func(p *Policy) {
			p.Workloads[0].FilesMode = "off"
			p.Workloads[0].ExecMode = "enforce"
		}, ""},
		{"exactly MaxRulePaths", func(p *Policy) { p.Workloads[0].WriteAllow = manyPaths(MaxRulePaths) }, ""},
	} {
		p := validPolicy()
		c.mutate(&p)
		err := p.Check()
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: %v, want an error mentioning %q", c.name, err, c.wantErr)
		}
	}
}
