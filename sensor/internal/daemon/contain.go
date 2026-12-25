// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// Stopping a workload's processes (docs/egress-lockdown.md, "Stopping an
// agent's processes"). Cutting the network leaves a running program at work
// on the host: a `rm -rf` started a moment before the kill switch finishes.
// The policy names what becomes of each workload's processes (only the
// server does, and only to stop them - config.Workload.Processes):
//
//   freeze  the cgroup is frozen (cgroup.freeze): every process stops where
//           it is and waits. Undone when the agent is active again: an
//           automatic quarantine may be a false alarm, and nothing is lost.
//   kill    frozen first, then killed (cgroup.kill), and it stays frozen: a
//           service manager that starts the agent again (Restart=always, a
//           container's restart policy) starts it frozen. Undone - thawed -
//           when the agent is active again.
//
// Only an agent's workload (one with an agent_id) is stopped, and only its
// own cgroups are touched: the topmost cgroup of each that it governs, never
// a slice (it holds other services), the cgroup
// root, the host's init, the sensor itself, Provenza's own services and
// containers or the host's core services - even when a policy says so. A
// workload governed by user (run_as_users) has no cgroup of its own: its
// processes are not stopped, and the heartbeat says so.
//
// The sensor remembers what it froze (contain.json in its state directory),
// so a restart neither thaws an agent nor kills it twice, and it thaws only
// what it froze itself. Every freeze, kill, thaw and refusal goes to
// Provenza, which records it in the organization's audit log.
//
// The local kill switch (the server unreachable for too long) cuts the
// network only: what the server last said about processes stays as it was.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

const (
	containFile = "contain.json"
	// a pass runs at least this often: new cgroups, writes that failed
	containEvery = 30 * time.Second

	stateFrozen = "frozen"
	stateKilled = "killed"
)

// What happened to a cgroup's processes (client.Containment.Action).
const (
	actFrozen  = "frozen"
	actKilled  = "killed"
	actThawed  = "thawed"
	actRefused = "refused"
	actFailed  = "failed"
)

type containEntry struct {
	Wid   uint32    `json:"wid"`
	State string    `json:"state"` // frozen | killed
	Since time.Time `json:"since"`
	// frozen while nothing ran in it (an ended run): no event for it, nor
	// for its kill or thaw, until a process is found there
	Empty bool `json:"empty,omitempty"`
	// killed, and then its cgroup was removed (a service manager clears up at
	// once): kept until the workload is no longer to be stopped, so a receipt
	// made a moment later still says what was done
	Gone bool `json:"gone,omitempty"`
}

// a cgroup left alone, and why (for the heartbeat; an event goes once)
type containNote struct {
	wid    uint32
	state  string
	reason string
}

type containment struct {
	root string // the cgroup root the paths are under
	file string // where the state is kept ("": nowhere, tests)

	mu      sync.Mutex
	cg      map[string]containEntry // by cgroup path under root
	refused map[string]containNote
	failed  map[string]containNote
	pass    sync.Mutex // one pass at a time

	kick   chan struct{}
	events *eventBuffer[client.Containment]
	now    func() time.Time

	lastPass time.Time // under mu: when apply last finished
	after    func()    // called after each pass (the stop acknowledgements, stopack.go)
}

func newContainment(root, stateDir string, cl *client.Client) *containment {
	c := &containment{
		root:    root,
		cg:      map[string]containEntry{},
		refused: map[string]containNote{},
		failed:  map[string]containNote{},
		kick:    make(chan struct{}, 1),
		events:  &eventBuffer[client.Containment]{name: "containment"},
		now:     time.Now,
	}
	if cl != nil {
		c.events.send = cl.Containments
	}
	if stateDir != "" {
		c.file = filepath.Join(stateDir, containFile)
		c.load()
	}
	return c
}

func (c *containment) load() {
	raw, err := os.ReadFile(c.file)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("containment state", "file", c.file, "err", err)
		}
		return
	}
	var saved map[string]containEntry
	if err := json.Unmarshal(raw, &saved); err != nil {
		slog.Warn("containment state unreadable: keeping what is frozen as it is", "file", c.file, "err", err)
		return
	}
	for rel, e := range saved {
		if validRel(rel) && (e.State == stateFrozen || e.State == stateKilled) {
			c.cg[rel] = e
		}
	}
}

func (c *containment) save() {
	if c.file == "" {
		return
	}
	raw, err := json.Marshal(c.cg)
	if err != nil {
		return
	}
	if err := writeFileAtomic(c.file, raw, 0o600); err != nil {
		slog.Warn("containment state not saved", "file", c.file, "err", err)
	}
}

// validRel: a path under the cgroup root as Walk names it.
func validRel(rel string) bool {
	return rel != "" && !strings.HasPrefix(rel, "/") && path.Clean(rel) == rel && !strings.HasPrefix(rel, "..")
}

// nudge asks for a pass soon (policy applied, new cgroups).
func (c *containment) nudge() {
	if c == nil {
		return
	}
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// ------------------------------------------------------------------ guard

// The host's core services and Provenza's own (as backend/app/services/
// agent_network.py reserves them), the init scope, people's sessions, and
// provenza-run, which holds every agent started with provenza-sensor run
// (each of those, provenza-agent-<id>-<random>, is its agent's own).
var reservedCgroup = regexp.MustCompile(
	`^(init\.scope|provenza-run|user@[^/]+\.service|session-[^/]+\.scope|provenza[^/]*\.(service|scope)` +
		`|(systemd-[^/]+|ssh|sshd|dbus|dbus-broker|polkit|cron|crond|anacron|atd|rsyslog|syslog-ng` +
		`|auditd|containerd|docker|podman|snapd|NetworkManager|ModemManager|networkd-dispatcher|chronyd|ntp|ntpd` +
		`|multipathd|udisks2|lvm2-[^/]+|irqbalance|thermald|accounts-daemon|packagekit|fwupd|unattended-upgrades` +
		`|apparmor|firewalld|ufw|qemu-guest-agent|open-vm-tools|vmtoolsd|cloud-init[^/]*|cloud-config|cloud-final` +
		`|google-guest-agent|amazon-ssm-agent|walinuxagent|getty@[^/]+|serial-getty@[^/]+)\.service)$`)

var reservedContainer = regexp.MustCompile(`(?i)^provenza`)

// guardHost: what the guard reads from the host (tests use their own).
type guardHost struct {
	// the cgroup of a process ("1", "self"), as a path under the root; "" unknown
	cgroupOf func(pid string) string
	// a container's name, when the host's list has one for this cgroup
	containerName func(rel string) string
}

// mayStop: "" when the processes of the cgroup rel may be stopped, else why not.
func mayStop(rel string, h guardHost) string {
	if !validRel(rel) {
		return "not a cgroup under the cgroup root"
	}
	base := path.Base(rel)
	if strings.HasSuffix(base, ".slice") {
		return "a slice: it holds other services"
	}
	if reservedCgroup.MatchString(base) {
		return "Provenza's own or one of the host's core services"
	}
	if h.containerName != nil && reservedContainer.MatchString(h.containerName(rel)) {
		return "one of Provenza's own containers"
	}
	for _, p := range []struct{ pid, what string }{{"1", "the host's init"}, {"self", "the sensor itself"}} {
		if h.cgroupOf == nil {
			break
		}
		cg := h.cgroupOf(p.pid)
		if cg == "" {
			return "cannot tell whether it holds " + p.what
		}
		if cg == rel || strings.HasPrefix(cg, rel+"/") {
			return "it holds " + p.what
		}
	}
	return ""
}

func (d *Daemon) guardHost() guardHost {
	return guardHost{
		cgroupOf: func(pid string) string {
			cg, err := cgroups.Of(pid)
			if err != nil {
				return ""
			}
			if d.cgUnder != "" {
				rest, ok := strings.CutPrefix(cg, d.cgUnder+"/")
				if !ok {
					return "/" // outside the root: an ancestor of nothing here
				}
				cg = rest
			}
			if cg == "" {
				return "/" // the root itself
			}
			return cg
		},
		containerName: func(rel string) string {
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, u := range d.units {
				if u.Cgroup == rel {
					return u.Name
				}
			}
			return ""
		},
	}
}

// ------------------------------------------------------------------ a pass

// containLoop runs a pass when nudged, and every containEvery.
func (d *Daemon) containLoop(ctx context.Context) {
	t := time.NewTicker(containEvery)
	defer t.Stop()
	for {
		d.containPass()
		select {
		case <-ctx.Done():
			return
		case <-d.contain.kick:
		case <-t.C:
		}
	}
}

// containPass brings every governed cgroup to what the policy says of its
// workload's processes.
func (d *Daemon) containPass() {
	d.containPassWith(d.guardHost())
}

func (d *Daemon) containPassWith(h guardHost) {
	if d.contain == nil {
		return
	}
	d.mu.Lock()
	if d.policy == nil {
		d.mu.Unlock()
		return // nothing known yet: what was frozen stays frozen
	}
	want := map[uint32]string{}
	for _, w := range d.policy.Workloads {
		// an agent's workload only: a service an administrator governs
		// loses its network when traffic stops, never its processes
		if w.AgentID != nil && (w.Processes == config.ProcessesFreeze || w.Processes == config.ProcessesKill) {
			want[w.ID] = w.Processes
		}
	}
	governed := map[uint32][]string{}
	for id, wid := range d.cgWid {
		if rel, ok := d.cgRel[id]; ok && wid < config.ReservedWorkloads {
			governed[wid] = append(governed[wid], rel)
		}
	}
	d.mu.Unlock()
	d.contain.apply(want, governed, h)
}

// topmost: the cgroups of the list none of whose ancestors is in it.
func topmost(rels []string) []string {
	have := map[string]bool{}
	for _, r := range rels {
		have[r] = true
	}
	var out []string
	for _, r := range rels {
		top := true
		for p := path.Dir(r); p != "." && p != "/"; p = path.Dir(p) {
			if have[p] {
				top = false
				break
			}
		}
		if top {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

func (c *containment) apply(want map[uint32]string, governed map[uint32][]string, h guardHost) {
	c.pass.Lock()
	defer c.pass.Unlock()

	type target struct {
		wid   uint32
		state string // config.ProcessesFreeze | ProcessesKill
	}
	targets := map[string]target{}
	for wid, state := range want {
		for _, rel := range topmost(governed[wid]) {
			targets[rel] = target{wid, state}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	rels := make([]string, 0, len(targets))
	for rel := range targets {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		t := targets[rel]
		if why := mayStop(rel, h); why != "" {
			if n, ok := c.refused[rel]; !ok || n.state != t.state {
				c.refused[rel] = containNote{t.wid, t.state, why}
				c.event(t.wid, actRefused, rel, c.count(rel), why)
				slog.Error("processes not stopped", "workload", t.wid, "cgroup", rel, "why", why)
			}
			continue
		}
		delete(c.refused, rel)
		e, had := c.cg[rel]
		had = had && !e.Gone // back under the same name: a new cgroup
		if had {
			// still frozen: say it again (nothing changes when it is)
			if err := c.write(rel, "cgroup.freeze", "1"); err != nil {
				if c.vanished(rel) {
					c.leave(rel, e)
					changed = true
					continue
				}
				c.fail(t.wid, t.state, rel, "freeze", err)
				continue
			}
			if n := c.count(rel); e.Empty && n > 0 {
				// frozen empty, and now something is in it
				e.Empty = false
				c.cg[rel] = e
				changed = true
				c.event(t.wid, actFrozen, rel, n, "")
				slog.Warn("processes frozen", "workload", t.wid, "cgroup", rel, "processes", n)
			}
		} else {
			n := c.count(rel)
			if err := c.write(rel, "cgroup.freeze", "1"); err != nil {
				if c.vanished(rel) {
					delete(c.failed, rel) // it ended by itself
					continue
				}
				c.fail(t.wid, t.state, rel, "freeze", err)
				continue
			}
			e = containEntry{Wid: t.wid, State: stateFrozen, Since: c.now().UTC(), Empty: n == 0}
			c.cg[rel] = e
			changed = true
			if n > 0 {
				c.event(t.wid, actFrozen, rel, n, "")
				slog.Warn("processes frozen", "workload", t.wid, "cgroup", rel, "processes", n)
			}
		}
		if t.state == config.ProcessesKill && e.State != stateKilled && !e.Empty {
			n := c.count(rel)
			if err := c.write(rel, "cgroup.kill", "1"); err != nil {
				if c.vanished(rel) {
					c.leave(rel, e)
					changed = true
					continue
				}
				c.fail(t.wid, t.state, rel, "kill", err)
				continue
			}
			e.State = stateKilled
			c.cg[rel] = e
			changed = true
			c.event(t.wid, actKilled, rel, n, "")
			slog.Warn("processes killed", "workload", t.wid, "cgroup", rel, "processes", n)
		}
		delete(c.failed, rel)
	}

	// what is no longer to be stopped: thawed (only what this sensor froze)
	for rel, e := range c.cg {
		if _, ok := targets[rel]; ok {
			continue
		}
		_, still := want[e.Wid]
		if e.Gone {
			if !still {
				delete(c.cg, rel) // whatever has its name now, this sensor did not freeze
				changed = true
			}
			continue
		}
		err := c.write(rel, "cgroup.freeze", "0")
		if err != nil && c.vanished(rel) {
			// the cgroup is gone, and its processes with it
			if still {
				c.leave(rel, e)
			} else {
				delete(c.cg, rel)
				delete(c.failed, rel)
			}
			changed = true
			continue
		}
		if err != nil {
			c.fail(e.Wid, "run", rel, "thaw", err)
			continue
		}
		delete(c.cg, rel)
		delete(c.failed, rel)
		changed = true
		if e.Empty {
			continue // nothing was frozen there
		}
		c.event(e.Wid, actThawed, rel, c.count(rel), "")
		slog.Info("processes thawed", "workload", e.Wid, "cgroup", rel)
	}
	for rel := range c.refused {
		if _, ok := targets[rel]; !ok {
			delete(c.refused, rel)
		}
	}
	for rel, n := range c.failed {
		if t, ok := targets[rel]; ok && t.state == n.state {
			continue
		}
		if _, ok := c.cg[rel]; ok && n.state == "run" {
			continue
		}
		delete(c.failed, rel)
	}
	if changed {
		c.save()
	}
	c.lastPass = c.now()
	if c.after != nil {
		go c.after()
	}
}

// vanished: the cgroup is not there any more.
func (c *containment) vanished(rel string) bool {
	_, err := os.Stat(filepath.Join(c.root, rel))
	return errors.Is(err, fs.ErrNotExist)
}

// leave notes that the cgroup of a workload still to be stopped is gone: what
// this sensor killed there stays known, one entry for each workload.
func (c *containment) leave(rel string, e containEntry) {
	delete(c.failed, rel)
	delete(c.cg, rel)
	if e.State != stateKilled || e.Empty {
		return
	}
	for r, o := range c.cg {
		if o.Gone && o.Wid == e.Wid {
			delete(c.cg, r)
		}
	}
	e.Gone = true
	c.cg[rel] = e
}

// passedSince: a pass finished after t.
func (c *containment) passedSince(t time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.lastPass.Before(t)
}

// held: what this sensor holds of a workload's processes - killed, frozen,
// not_stopped (refused or failed) - or "" when nothing yet. What it killed
// counts until the stop is over, also when nothing is left of it.
func (c *containment) held(wid uint32) string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := ""
	for _, e := range c.cg {
		if e.Wid != wid {
			continue
		}
		if e.State == stateKilled || out == "" {
			out = map[string]string{stateKilled: heldKilled, stateFrozen: heldFrozen}[e.State]
		}
	}
	for _, n := range c.refused {
		if n.wid == wid {
			return heldNotStopped
		}
	}
	for _, n := range c.failed {
		if n.wid == wid {
			return heldNotStopped
		}
	}
	return out
}

// fail notes a write that did not go through: one event per cgroup and
// state, retried at every pass.
func (c *containment) fail(wid uint32, state, rel, what string, err error) {
	why := fmt.Sprintf("%s: %v", what, err)
	if errors.Is(err, fs.ErrNotExist) && what == "kill" {
		why = "kill: this kernel has no cgroup.kill (Linux 5.14 or later): the processes stay frozen"
	}
	if n, ok := c.failed[rel]; ok && n.state == state {
		return
	}
	c.failed[rel] = containNote{wid, state, why}
	c.event(wid, actFailed, rel, c.count(rel), why)
	slog.Error("processes", "workload", wid, "cgroup", rel, "err", why)
}

func (c *containment) event(wid uint32, action, rel string, processes int, reason string) {
	c.events.add(client.Containment{
		WorkloadID: wid, Action: action, Cgroup: rel, Processes: processes, Reason: reason, Ts: c.now().UTC(),
	})
}

// write writes value to one of the cgroup's files, which must exist.
func (c *containment) write(rel, file, value string) error {
	f, err := os.OpenFile(filepath.Join(c.root, rel, file), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(value); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// count: the processes in the cgroup and below it.
func (c *containment) count(rel string) int {
	n := 0
	_ = filepath.WalkDir(filepath.Join(c.root, rel), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		f, err := os.Open(filepath.Join(p, "cgroup.procs"))
		if err != nil {
			return nil
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) != "" {
				n++
			}
		}
		f.Close()
		return nil
	})
	return n
}

// notes: for the heartbeat - what was left running, and why.
func (c *containment) notes() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for rel, n := range c.refused {
		out = append(out, fmt.Sprintf("workload %d: the processes in %s were not stopped (%s)", n.wid, rel, n.reason))
	}
	for rel, n := range c.failed {
		out = append(out, fmt.Sprintf("workload %d: %s: %s", n.wid, rel, n.reason))
	}
	sort.Strings(out)
	return out
}

// stopped: what this sensor holds stopped now, by workload (frozen or killed).
func (c *containment) stopped() map[uint32]string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[uint32]string{}
	for _, e := range c.cg {
		if !e.Gone && out[e.Wid] != stateKilled {
			out[e.Wid] = e.State
		}
	}
	return out
}

// usersOnlyNotes: workloads to stop that are also governed by user: those
// processes are outside their cgroups, and the sensor cannot stop them.
func usersOnlyNotes(p *config.Policy) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, w := range p.Workloads {
		if w.AgentID == nil || (w.Processes != config.ProcessesFreeze && w.Processes != config.ProcessesKill) {
			continue
		}
		users := w.RunAsUsers
		if w.Signed {
			users = append(append([]string(nil), w.RunAsUsers...), w.ExtraUsers...)
		}
		if len(users) > 0 {
			out = append(out, fmt.Sprintf("workload %d: processes that run as %s outside its cgroups cannot be "+
				"stopped by the sensor (only its network is cut): run the agent as a service, a container or "+
				"with provenza-sensor run", w.ID, strings.Join(users, ", ")))
		}
	}
	return out
}
