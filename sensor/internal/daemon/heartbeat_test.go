// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

// A workload's report counts the processes in its own cgroups: those of a
// cgroup below it too, another workload's and ungoverned ones never.
func TestWorkloadReportsCountProcesses(t *testing.T) {
	root := t.TempDir()
	for rel, procs := range map[string]string{
		"system.slice/a.service":     "11\n12\n",
		"system.slice/a.service/sub": "13\n",
		"system.slice/b.service":     "",
		"system.slice/other.service": "99\n",
	} {
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(procs), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d := &Daemon{
		cfg: config.Settings{CgroupRoot: root},
		policy: &config.Policy{Version: "7", Workloads: []config.Workload{
			{ID: 1, Mode: "enforce"}, {ID: 2, Mode: "observe"}, {ID: 3, Mode: "observe"}}},
		cgWid: map[uint64]uint32{10: 1, 11: 1, 20: 2, 30: 3, 90: widProxyHeld},
		cgRel: map[uint64]string{
			10: "system.slice/a.service", 11: "system.slice/a.service/sub", 20: "system.slice/b.service",
			30: "system.slice/gone.service", 90: "system.slice/other.service"},
	}
	ver, enforcing, got := d.workloadReports()
	if ver != "7" || !enforcing {
		t.Fatalf("version %q, enforcing %v", ver, enforcing)
	}
	want := []client.WorkloadReport{{ID: 1, Cgroups: 2, Processes: 3}, {ID: 2, Cgroups: 1}, {ID: 3, Cgroups: 1}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Cgroups != want[i].Cgroups || got[i].Processes != want[i].Processes {
			t.Fatalf("workload %d: got %+v, want %+v", want[i].ID, got[i], want[i])
		}
	}
	if ver, enforcing, got := (&Daemon{}).workloadReports(); ver != "" || enforcing || got != nil {
		t.Fatal("reports without a policy")
	}
}
