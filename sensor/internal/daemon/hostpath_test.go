// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func TestTheHostsPathsAreLookedUpInItsRoot(t *testing.T) {
	root := t.TempDir()
	saved := hostRootPath
	defer func() { hostRootPath = saved }()

	hostRootPath = root
	if got, note := hostRoot(); got != root || note != "" {
		t.Fatalf("host root %q %q", got, note)
	}
	hostRootPath = filepath.Join(root, "not-there")
	if got, _ := hostRoot(); got != "/" {
		t.Fatalf("without the host's root, the sensor's own view: %q", got)
	}
}

func TestAnAbsoluteLinkStaysInTheRoot(t *testing.T) {
	// A container's /etc/cron.d -> /etc/real-cron is its own /etc/real-cron,
	// not the host's.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/real-cron"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/real-cron", filepath.Join(root, "etc/cron.d")); err != nil {
		t.Fatal(err)
	}
	r := openRoot(root)
	defer r.close()
	got, err := r.stat("/etc/cron.d")
	if err != nil {
		t.Fatal(err)
	}
	want, _, err := statKey(filepath.Join(root, "etc/real-cron"))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %v, want %v (the link followed inside the root)", got, want)
	}
}

func TestAPlaceTheSensorCannotSearchIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches any directory; run as an ordinary user")
	}
	root := t.TempDir()
	for _, d := range []string{"home/bob/.ssh", "srv/closed/work"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"home/bob", "srv/closed"} {
		if err := os.Chmod(filepath.Join(root, d), 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(filepath.Join(root, d), 0o755)
	}

	h := protectHost{root: root}
	inodes, _, missed := h.resolve([]protectRule{{"/home/bob/.ssh", prw}, {"/etc/not-there", pw}})
	if len(inodes) != 0 || len(missed) != 1 || missed["/home/bob/.ssh"] != "no access" {
		t.Fatalf("inodes %v, missed %v", inodes, missed)
	}

	saved := hostRootPath
	defer func() { hostRootPath = saved }()
	hostRootPath = root
	p := &config.Policy{Workloads: []config.Workload{
		{ID: 7, FilesMode: config.RulesEnforce, WriteAllow: []string{"/srv/closed/work"}},
	}}
	r, byWl := fileRules(p, nil)
	if len(r.Write) != 0 || byWl[7]["/srv/closed/work"] != "no access" {
		t.Fatalf("write %v, missed %v", r.Write, byWl)
	}
	notes := fileRuleNotes(byWl)
	if len(notes) != 1 || !strings.Contains(notes[0], "workload 7") || !strings.Contains(notes[0], "/srv/closed/work (no access)") {
		t.Fatalf("notes %v", notes)
	}
}

func TestMissedPathsAreListedBriefly(t *testing.T) {
	m := missedPaths{}
	for _, p := range []string{"/g", "/f", "/e", "/d", "/c", "/b", "/a"} {
		m.add(p, os.ErrPermission)
	}
	m.add("/a", os.ErrNotExist) // the first reason stays
	want := "/a (no access), /b (no access), /c (no access), /d (no access), /e (no access), and 2 more"
	if got := m.list(); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestWhatIsNotAppliedReachesTheWarnings(t *testing.T) {
	d := &Daemon{
		protectNotes:  []string{"1 protected place(s) could not be looked up"},
		fileRuleNotes: []string{"workload 7: 1 allowed path(s) could not be looked up"},
	}
	all := strings.Join(d.warnings(), "\n")
	if !strings.Contains(all, "protected place") || !strings.Contains(all, "workload 7") {
		t.Fatalf("warnings %q", all)
	}
}
