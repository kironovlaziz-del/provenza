// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

// a cgroup tree on a plain directory: cgroup.freeze, cgroup.kill and
// cgroup.procs are ordinary files here
type fakeCgroups struct {
	t    *testing.T
	root string
}

func newFakeCgroups(t *testing.T) *fakeCgroups {
	return &fakeCgroups{t: t, root: t.TempDir()}
}

func (f *fakeCgroups) mk(rel string, pids ...string) {
	f.t.Helper()
	dir := filepath.Join(f.root, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	for name, body := range map[string]string{
		"cgroup.freeze": "0", "cgroup.kill": "", "cgroup.procs": strings.Join(pids, "\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fakeCgroups) read(rel, file string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.root, rel, file))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// a host where init and the sensor live elsewhere
var plainHost = guardHost{
	cgroupOf: func(pid string) string {
		if pid == "1" {
			return "init.scope"
		}
		return "system.slice/provenzasensor.service"
	},
}

func actions(c *containment) []string {
	c.events.mu.Lock()
	defer c.events.mu.Unlock()
	var out []string
	for _, e := range c.events.buf {
		out = append(out, e.Action+" "+e.Cgroup)
	}
	c.events.buf = nil
	return out
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFreezeThenThawWhenTheAgentIsActiveAgain(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101", "102")
	f.mk("system.slice/agent.service/worker", "103")
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {"system.slice/agent.service", "system.slice/agent.service/worker"}}

	c.apply(map[uint32]string{7: config.ProcessesFreeze}, gov, plainHost)
	if got := f.read("system.slice/agent.service", "cgroup.freeze"); got != "1" {
		t.Fatalf("cgroup.freeze = %q, want 1", got)
	}
	if got := f.read("system.slice/agent.service/worker", "cgroup.freeze"); got != "0" {
		t.Fatal("only the topmost cgroup is written: the freezer is hierarchical")
	}
	if got := f.read("system.slice/agent.service", "cgroup.kill"); got != "" {
		t.Fatal("a freeze kills nothing")
	}
	c.events.mu.Lock()
	if n := c.events.buf[0].Processes; n != 3 {
		t.Errorf("processes = %d, want 3 (the cgroup and below it)", n)
	}
	c.events.mu.Unlock()
	if got := actions(c); !same(got, []string{"frozen system.slice/agent.service"}) {
		t.Fatalf("events %v", got)
	}

	// the same again: nothing new happens
	c.apply(map[uint32]string{7: config.ProcessesFreeze}, gov, plainHost)
	if got := actions(c); len(got) != 0 {
		t.Fatalf("a second pass reported %v", got)
	}

	// the agent is active again
	c.apply(map[uint32]string{}, gov, plainHost)
	if got := f.read("system.slice/agent.service", "cgroup.freeze"); got != "0" {
		t.Fatalf("cgroup.freeze = %q after the agent is active again, want 0", got)
	}
	if got := actions(c); !same(got, []string{"thawed system.slice/agent.service"}) {
		t.Fatalf("events %v", got)
	}
}

func TestKillFreezesFirstKillsOnceAndStaysFrozen(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {"system.slice/agent.service"}}

	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	if f.read("system.slice/agent.service", "cgroup.freeze") != "1" || f.read("system.slice/agent.service", "cgroup.kill") != "1" {
		t.Fatal("kill: frozen and killed")
	}
	if got := actions(c); !same(got, []string{"frozen system.slice/agent.service", "killed system.slice/agent.service"}) {
		t.Fatalf("events %v", got)
	}

	// the service manager started it again: it stays frozen, not killed again
	if err := os.WriteFile(filepath.Join(f.root, "system.slice/agent.service/cgroup.kill"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	if f.read("system.slice/agent.service", "cgroup.kill") != "" {
		t.Fatal("killed twice in one stop")
	}
	if f.read("system.slice/agent.service", "cgroup.freeze") != "1" {
		t.Fatal("not frozen any more")
	}

	// a quarantine that becomes a kill switch: kill then
	f.mk("system.slice/other.service", "201")
	gov[8] = []string{"system.slice/other.service"}
	c.apply(map[uint32]string{7: config.ProcessesKill, 8: config.ProcessesFreeze}, gov, plainHost)
	actions(c)
	c.apply(map[uint32]string{7: config.ProcessesKill, 8: config.ProcessesKill}, gov, plainHost)
	if got := actions(c); !same(got, []string{"killed system.slice/other.service"}) {
		t.Fatalf("events %v", got)
	}
}

func TestWhatWasFrozenSurvivesARestart(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	state := t.TempDir()
	gov := map[uint32][]string{7: {"system.slice/agent.service"}}
	c := newContainment(f.root, state, nil)
	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	actions(c)
	if err := os.WriteFile(filepath.Join(f.root, "system.slice/agent.service/cgroup.kill"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// a new sensor process: it knows the kill was done, and what to thaw later
	c2 := newContainment(f.root, state, nil)
	c2.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	if f.read("system.slice/agent.service", "cgroup.kill") != "" {
		t.Fatal("killed again after a restart")
	}
	if got := actions(c2); len(got) != 0 {
		t.Fatalf("events after a restart: %v", got)
	}
	c2.apply(map[uint32]string{}, gov, plainHost)
	if f.read("system.slice/agent.service", "cgroup.freeze") != "0" {
		t.Fatal("not thawed after a restart")
	}
}

func TestOnlyWhatTheSensorFrozeIsThawed(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	// frozen by someone else (an administrator, systemctl freeze)
	if err := os.WriteFile(filepath.Join(f.root, "system.slice/agent.service/cgroup.freeze"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newContainment(f.root, t.TempDir(), nil)
	c.apply(map[uint32]string{}, map[uint32][]string{7: {"system.slice/agent.service"}}, plainHost)
	if f.read("system.slice/agent.service", "cgroup.freeze") != "1" {
		t.Fatal("thawed a cgroup the sensor did not freeze")
	}
}

func TestAGoneCgroupIsForgotten(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {"system.slice/agent.service"}}
	c.apply(map[uint32]string{7: config.ProcessesFreeze}, gov, plainHost)
	actions(c)
	if err := os.RemoveAll(filepath.Join(f.root, "system.slice/agent.service")); err != nil {
		t.Fatal(err)
	}
	c.apply(map[uint32]string{}, map[uint32][]string{}, plainHost)
	if got := actions(c); len(got) != 0 || len(c.cg) != 0 {
		t.Fatalf("events %v, kept %v", got, c.cg)
	}
}

func TestWhatWasKilledIsRememberedWhenItsCgroupIsGone(t *testing.T) {
	const rel = "system.slice/agent.service"
	f := newFakeCgroups(t)
	f.mk(rel, "101")
	dir := t.TempDir()
	c := newContainment(f.root, dir, nil)
	kill, gov := map[uint32]string{7: config.ProcessesKill}, map[uint32][]string{7: {rel}}
	gone := func() {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(f.root, rel)); err != nil {
			t.Fatal(err)
		}
	}
	c.apply(kill, gov, plainHost)
	actions(c)
	gone()
	// the pass still has it in its list, then no longer, then the sensor starts again
	c.apply(kill, gov, plainHost)
	c.apply(kill, map[uint32][]string{}, plainHost)
	if got := actions(c); len(got) != 0 || len(c.notes()) != 0 {
		t.Fatalf("a cgroup that is gone is no failure: %v, %v", got, c.notes())
	}
	c = newContainment(f.root, dir, nil)
	c.apply(kill, map[uint32][]string{}, plainHost)
	if c.held(7) != heldKilled || len(c.stopped()) != 0 {
		t.Fatalf("held %q, stopped now %v", c.held(7), c.stopped())
	}
	// started again by its service manager: stopped like any other
	f.mk(rel, "102")
	c.apply(kill, gov, plainHost)
	if got := actions(c); !same(got, []string{"frozen " + rel, "killed " + rel}) {
		t.Fatalf("events %v", got)
	}
	gone()
	c.apply(kill, map[uint32][]string{}, plainHost)
	// the stop is over: forgotten, and what has the name by then is not touched
	f.mk(rel, "103")
	if err := os.WriteFile(filepath.Join(f.root, rel, "cgroup.freeze"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.apply(map[uint32]string{}, gov, plainHost)
	if c.held(7) != "" || len(c.cg) != 0 || f.read(rel, "cgroup.freeze") != "1" {
		t.Fatalf("held %q, kept %v", c.held(7), c.cg)
	}
}

func TestACgroupThatEndedByItselfIsNoFailure(t *testing.T) {
	c := newContainment(t.TempDir(), "", nil)
	c.apply(map[uint32]string{7: config.ProcessesKill}, map[uint32][]string{7: {"system.slice/agent.service"}}, plainHost)
	if got := actions(c); len(got) != 0 || c.held(7) != "" {
		t.Fatalf("events %v, held %q", got, c.held(7))
	}
}

func TestNeverTheHostNorProvenzaNorTheSensor(t *testing.T) {
	cases := map[string]string{
		"system.slice":                                 "a slice",
		"system.slice/sshd.service":                    "core services",
		"system.slice/systemd-journald.service":        "core services",
		"system.slice/provenza-api.service":            "core services",
		"system.slice/provenzasensor.service":          "core services",
		"system.slice/docker.service":                  "core services",
		"user.slice/user-1000.slice/user@1000.service": "core services",
		"user.slice/user-1000.slice/session-3.scope":   "core services",
		"init.scope":                  "core services",
		"provenza-run":                "core services",
		"system.slice/holder.service": "holds the sensor itself",
		"machine.slice/libpod-" + strings.Repeat("a", 64) + ".scope": "Provenza's own containers",
	}
	host := guardHost{
		cgroupOf: func(pid string) string {
			if pid == "1" {
				return "init.scope"
			}
			return "system.slice/holder.service/sensor"
		},
		containerName: func(rel string) string {
			if strings.HasPrefix(rel, "machine.slice/libpod-") {
				return "provenza-db"
			}
			return ""
		},
	}
	for rel, want := range cases {
		why := mayStop(rel, host)
		if why == "" || !strings.Contains(why, strings.Split(want, " ")[len(strings.Split(want, " "))-1]) {
			t.Errorf("%s: %q, want a refusal (%s)", rel, why, want)
		}
	}
	for _, rel := range []string{
		"system.slice/agent.service",
		"system.slice/docker-" + strings.Repeat("b", 64) + ".scope",
		"provenza-run/provenza-agent-4-0123456789abcdef",
		"system.slice/sshd-agent.service",
	} {
		if why := mayStop(rel, host); why != "" {
			t.Errorf("%s: refused (%s)", rel, why)
		}
	}
	unknown := guardHost{cgroupOf: func(string) string { return "" }}
	if why := mayStop("system.slice/agent.service", unknown); why == "" {
		t.Error("when it cannot tell where init and the sensor are, it stops nothing")
	}
}

func TestARefusalIsReportedOnceAndNothingIsWritten(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/sshd.service", "22")
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {"system.slice/sshd.service"}}
	for i := 0; i < 3; i++ {
		c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	}
	if f.read("system.slice/sshd.service", "cgroup.freeze") != "0" || f.read("system.slice/sshd.service", "cgroup.kill") != "" {
		t.Fatal("a refused cgroup was written")
	}
	if got := actions(c); !same(got, []string{"refused system.slice/sshd.service"}) {
		t.Fatalf("events %v", got)
	}
	if notes := c.notes(); len(notes) != 1 || !strings.Contains(notes[0], "were not stopped") {
		t.Fatalf("notes %v", notes)
	}
	c.apply(map[uint32]string{}, gov, plainHost)
	if notes := c.notes(); len(notes) != 0 {
		t.Fatalf("notes after the stop ended: %v", notes)
	}
}

func TestNoCgroupKillIsAFailureAndTheProcessesStayFrozen(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	if err := os.Remove(filepath.Join(f.root, "system.slice/agent.service/cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	c := newContainment(f.root, t.TempDir(), nil)
	gov := map[uint32][]string{7: {"system.slice/agent.service"}}
	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	c.apply(map[uint32]string{7: config.ProcessesKill}, gov, plainHost)
	if f.read("system.slice/agent.service", "cgroup.freeze") != "1" {
		t.Fatal("not frozen")
	}
	got := actions(c)
	if !same(got, []string{"frozen system.slice/agent.service", "failed system.slice/agent.service"}) {
		t.Fatalf("events %v (one failure, not one per pass)", got)
	}
	if notes := c.notes(); len(notes) != 1 || !strings.Contains(notes[0], "Linux 5.14") {
		t.Fatalf("notes %v", notes)
	}
}

func TestAWorkloadGovernedByUserSaysItsProcessesAreNotStopped(t *testing.T) {
	agent := int64(5)
	p := &config.Policy{Workloads: []config.Workload{
		{ID: 1, AgentID: &agent, Processes: config.ProcessesKill, RunAsUsers: []string{"agent"}},
		{ID: 2, AgentID: &agent, Processes: config.ProcessesKill, CgroupPatterns: []string{"system.slice/a.service"}},
		{ID: 3, AgentID: &agent, RunAsUsers: []string{"other"}},
		{ID: 4, Processes: config.ProcessesKill, RunAsUsers: []string{"svc"}},
	}}
	notes := usersOnlyNotes(p)
	if len(notes) != 1 || !strings.Contains(notes[0], "workload 1") || !strings.Contains(notes[0], "agent") {
		t.Fatalf("notes %v", notes)
	}
}

func TestTheDaemonStopsOnlyWhatThePolicySays(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/a.service", "1")
	f.mk("system.slice/b.service", "2")
	f.mk("provenza-proxy-0123456789abcdef", "3")
	f.mk("system.slice/c.service", "4")
	agent := int64(5)
	c := newContainment(f.root, "", nil)
	d := &Daemon{
		contain: c,
		policy: &config.Policy{Workloads: []config.Workload{
			{ID: 1, AgentID: &agent, Processes: config.ProcessesFreeze},
			{ID: 2, AgentID: &agent},
			{ID: 3, Processes: config.ProcessesKill}, // no agent: never stopped
		}},
		cgWid: map[uint64]uint32{10: 1, 11: 2, 12: config.ReservedWorkloads + 1, 13: 3},
		cgRel: map[uint64]string{10: "system.slice/a.service", 11: "system.slice/b.service",
			12: "provenza-proxy-0123456789abcdef", 13: "system.slice/c.service"},
	}
	d.policy.Workloads = append(d.policy.Workloads,
		config.Workload{ID: config.ReservedWorkloads + 1, AgentID: &agent, Processes: config.ProcessesKill})
	d.containPassWith(plainHost)
	if f.read("system.slice/a.service", "cgroup.freeze") != "1" {
		t.Fatal("workload 1 not frozen")
	}
	if f.read("system.slice/b.service", "cgroup.freeze") != "0" {
		t.Fatal("workload 2 frozen")
	}
	if f.read("provenza-proxy-0123456789abcdef", "cgroup.freeze") != "0" {
		t.Fatal("the egress proxy's cgroup was touched")
	}
	if f.read("system.slice/c.service", "cgroup.freeze") != "0" || f.read("system.slice/c.service", "cgroup.kill") != "" {
		t.Fatal("a workload no agent is linked to was stopped")
	}
	if d.contain.stopped()[1] != stateFrozen {
		t.Fatalf("stopped %v", d.contain.stopped())
	}

	// no policy yet (a start without one): nothing is thawed
	d.policy = nil
	d.containPassWith(plainHost)
	if f.read("system.slice/a.service", "cgroup.freeze") != "1" {
		t.Fatal("thawed without a policy")
	}
}

func TestContainmentEventsGoToTheControlPlane(t *testing.T) {
	f := newFakeCgroups(t)
	f.mk("system.slice/agent.service", "101")
	var sent []client.Containment
	c := newContainment(f.root, "", nil)
	c.events.send = func(_ context.Context, cs []client.Containment) error {
		sent = append(sent, cs...)
		return nil
	}
	now := time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.apply(map[uint32]string{7: config.ProcessesKill}, map[uint32][]string{7: {"system.slice/agent.service"}}, plainHost)
	c.events.flush(context.Background())
	if len(sent) != 2 || sent[1].Action != actKilled || sent[1].WorkloadID != 7 || sent[1].Processes != 1 ||
		!sent[1].Ts.Equal(now) {
		t.Fatalf("sent %+v", sent)
	}
}
