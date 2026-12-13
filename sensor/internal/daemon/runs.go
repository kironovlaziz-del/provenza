// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// Ended runs. `provenza-sensor --agent N run -- <command>` gets a cgroup of
// its own (provenza-agent-N-<random>, run.go); when the command and
// everything it started have exited, nothing is left in it. Such a cgroup
// is removed at the next walk of the cgroups (resyncCgroups, every 30
// seconds and at start), so ended runs do not pile up - nor does a stop
// freeze and kill a row of empty cgroups.

import (
	"log/slog"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
)

// runSettle: a run cgroup is made empty and its client moves itself in
// right after (run.go); until then an empty one is not an ended one.
const runSettle = time.Minute

// runMade notes when the run cgroup rel was made.
func (d *Daemon) runMade(rel string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.runsMade == nil {
		d.runsMade = map[string]time.Time{}
	}
	d.runsMade[rel] = d.now()
}

// endedRuns removes the agent run cgroups nothing runs in any more (only
// the sensor's own: made by root, named as run.go names them) and returns
// their ids. One made less than runSettle ago is left alone, and one that
// cannot be removed (a process moved in meanwhile, a cgroup below it) stays.
func (d *Daemon) endedRuns(dirs []cgroups.Dir, remove func(rel string) error) map[uint64]bool {
	now := d.now()
	d.mu.Lock()
	made := make(map[string]time.Time, len(d.runsMade))
	for rel, at := range d.runsMade {
		if now.Sub(at) >= runSettle {
			delete(d.runsMade, rel) // settled: what is left of it is decided below
			continue
		}
		made[rel] = at
	}
	d.mu.Unlock()

	out := map[uint64]bool{}
	for _, dir := range dirs {
		if _, isRun := cgroups.RunAgent(dir.Rel, dir.UID); !isRun {
			continue
		}
		if _, fresh := made[dir.Rel]; fresh || !cgroups.Empty(d.cfg.CgroupRoot, dir.Rel) {
			continue
		}
		if err := remove(dir.Rel); err != nil {
			continue
		}
		out[dir.ID] = true
		slog.Info("run: ended", "cgroup", dir.Rel)
	}
	return out
}

// now: the daemon's clock (tests set d.clock).
func (d *Daemon) now() time.Time {
	if d.clock != nil {
		return d.clock()
	}
	return time.Now()
}
