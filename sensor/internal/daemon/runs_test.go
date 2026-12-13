// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func TestAnEndedRunIsRemoved(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	d := &Daemon{cfg: config.Settings{CgroupRoot: root}, clock: func() time.Time { return now }}

	const (
		ended   = "provenza-run/provenza-agent-293-0315dbb72f53a906"
		running = "provenza-run/provenza-agent-293-253b49f848c8fedd"
		fresh   = "provenza-run/provenza-agent-293-29fcca6ccc55403a"
		other   = "system.slice/agent.service"
		users   = "provenza-run/provenza-agent-293-32ab4a5ba11034f2" // not made by root
	)
	populated := map[string]string{ended: "0", running: "1", fresh: "0", other: "0", users: "0"}
	for rel, p := range populated {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel, "cgroup.events"), []byte("populated "+p+"\nfrozen 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dirs := []cgroups.Dir{
		{Rel: ended, ID: 1}, {Rel: running, ID: 2}, {Rel: fresh, ID: 3}, {Rel: other, ID: 4}, {Rel: users, ID: 5, UID: 1000},
	}
	d.runMade(fresh) // its client has not moved in yet

	var removed []string
	remove := func(rel string) error { removed = append(removed, rel); return nil }
	got := d.endedRuns(dirs, remove)
	if len(got) != 1 || !got[1] || len(removed) != 1 || removed[0] != ended {
		t.Fatalf("ended %v, removed %v: only the empty run cgroup made a while ago", got, removed)
	}

	// a minute later the fresh one, still empty, has ended too
	now = now.Add(runSettle)
	removed = nil
	got = d.endedRuns(dirs, remove)
	sort.Strings(removed)
	if len(got) != 2 || !got[3] || len(removed) != 2 {
		t.Fatalf("ended %v, removed %v", got, removed)
	}
	if len(d.runsMade) != 0 {
		t.Fatalf("settled runs are forgotten: %v", d.runsMade)
	}

	// one that cannot be removed (a process came in meanwhile) stays
	refuse := func(string) error { return os.ErrExist }
	if got := d.endedRuns(dirs, refuse); len(got) != 0 {
		t.Fatalf("ended %v", got)
	}
}

func TestAStopRecordsOnlyCgroupsWithProcesses(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("provenza-run/provenza-agent-7-0000000000000001")        // an ended run
	f.mk("provenza-run/provenza-agent-7-0000000000000002", "101") // the running one
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {
		"provenza-run/provenza-agent-7-0000000000000001",
		"provenza-run/provenza-agent-7-0000000000000002",
	}}

	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	want := []string{
		"frozen provenza-run/provenza-agent-7-0000000000000002",
		"killed provenza-run/provenza-agent-7-0000000000000002",
	}
	if got := actions(c); !same(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	if f.read("provenza-run/provenza-agent-7-0000000000000001", "cgroup.freeze") != "1" {
		t.Fatal("an empty cgroup is frozen all the same: what comes into it stays stopped")
	}

	// a process comes into the empty one: now it is recorded, and killed
	if err := os.WriteFile(filepath.Join(f.root, "provenza-run/provenza-agent-7-0000000000000001", "cgroup.procs"), []byte("202"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	want = []string{
		"frozen provenza-run/provenza-agent-7-0000000000000001",
		"killed provenza-run/provenza-agent-7-0000000000000001",
	}
	if got := actions(c); !same(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}

	// lifted: an empty one frozen and still empty is thawed without a record
	f.mk("provenza-run/provenza-agent-7-0000000000000003")
	gov[7] = append(gov[7], "provenza-run/provenza-agent-7-0000000000000003")
	c.apply(map[uint32]string{7: config.ProcessesFreeze}, gov, plainHost)
	if got := actions(c); len(got) != 0 {
		t.Fatalf("events %v", got)
	}
	c.apply(map[uint32]string{}, gov, plainHost)
	for _, got := range actions(c) {
		if got == "thawed provenza-run/provenza-agent-7-0000000000000003" {
			t.Fatalf("an empty cgroup's thaw is not recorded: %v", got)
		}
	}
	if f.read("provenza-run/provenza-agent-7-0000000000000003", "cgroup.freeze") != "0" {
		t.Fatal("it is thawed all the same")
	}
}
