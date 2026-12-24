// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// The organization's own places (docs/egress-lockdown.md, "The
// organization's own places"): paths a workload may neither open nor change,
// whatever its mode, beside the built-in ones (protect.go). The server names
// them per workload, so one agent can be let in where the others are not.
//
// Like the agent's own rules they name paths as the agent sees them, and are
// looked up from the host and from inside every mount namespace the
// workload's processes run in, every ruleRefresh. A place that is not there
// yet is kept by its name in its directory: making it is refused too.
//
// Workloads with the same places share one set in the kernel: an
// organization-wide list costs the same for one agent and for a thousand.

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
	"github.com/kironovlaziz-del/provenza/sensor/internal/kern"
)

// placeSet: workloads held to the same places.
type placeSet struct {
	id     uint32
	places []config.Place
	wids   []uint32
}

// placeSets groups the policy's workloads by their places. A set's id comes
// from its content, so it stays the same from one refresh to the next.
func placeSets(p *config.Policy) []placeSet {
	if p == nil {
		return nil
	}
	byKey := map[string]*placeSet{}
	for _, w := range p.Workloads {
		if len(w.Places) == 0 || w.ID >= config.ReservedWorkloads {
			continue
		}
		places := bothPlaces(w.Places, nil) // sorted, each path once
		var key strings.Builder
		for _, pl := range places {
			fmt.Fprintf(&key, "%t %s\x00", pl.Trap, pl.Path)
		}
		s := byKey[key.String()]
		if s == nil {
			s = &placeSet{places: places}
			byKey[key.String()] = s
		}
		s.wids = append(s.wids, w.ID)
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	used := map[uint32]bool{0: true} // 0: no set
	var out []placeSet
	for _, k := range keys {
		id := uint32(fnv1a(k))
		for used[id] {
			id++
		}
		used[id] = true
		byKey[k].id = id
		out = append(out, *byKey[k])
	}
	return out
}

// kernelPlaces: the sets as the kernel holds them, and the places that could
// not be looked up for another reason than not being there.
func kernelPlaces(sets []placeSet, host string, procs map[uint32][]int) (kern.Places, missedPaths) {
	out := kern.Places{
		Sets:   map[uint32]uint32{},
		Inodes: map[bpfobj.WorkdirKey]uint32{},
		Names:  map[bpfobj.ExecNameKey]uint32{},
	}
	missed := missedPaths{}
	for _, s := range sets {
		var pids []int
		for _, wid := range s.wids {
			out.Sets[wid] = s.id
			pids = append(pids, procs[wid]...)
		}
		for _, dir := range ruleRoots(host, pids) {
			root := openRoot(dir)
			for _, p := range s.places {
				flags := uint32(bpfobj.PPlace)
				if p.Trap {
					flags = bpfobj.PTrap
				}
				if k, err := root.stat(p.Path); err == nil {
					out.Inodes[bpfobj.WorkdirKey{Wid: s.id, Dev: k.Dev, Ino: k.Ino}] |= flags
				} else if dir == host && !notThere(err) {
					missed.add(p.Path, err)
				}
				if d, err := root.stat(filepath.Dir(p.Path)); err == nil {
					out.Names[bpfobj.ExecNameKey{Wid: s.id, Dev: d.Dev, Dir: d.Ino,
						Name: fnv1a(filepath.Base(p.Path))}] |= flags
				} else if dir == host && !notThere(err) {
					missed.add(p.Path, err)
				}
			}
			root.close()
		}
	}
	return out, missed
}

// placesNotHeld: this kernel cannot hold anyone to them.
const placesNotHeld = "the organization's own protected places are NOT enforced on this host: " +
	"it needs BPF LSM with every hook of the protected places"

func (d *Daemon) refreshPlaces() {
	if d.kernel == nil {
		return
	}
	d.mu.Lock()
	p := d.policy
	d.mu.Unlock()
	sets := placeSets(p)
	var notes []string
	if len(sets) > 0 && len(d.kernel.Protect) != len(bpfobj.ProtectProgs) {
		notes = append(notes, placesNotHeld)
	}
	if len(d.kernel.Protect) > 0 {
		host, _ := hostRoot()
		places, missed := kernelPlaces(sets, host, d.governedProcs())
		if err := d.kernel.SetPlaces(places); err != nil {
			slog.Error("the organization's own places", "err", err)
			notes = append(notes, "the organization's own protected places are not all enforced: "+err.Error())
		}
		if len(missed) > 0 {
			notes = append(notes, fmt.Sprintf("%d of the organization's own protected place(s) could not be looked up, "+
				"so they are not protected: %s", len(missed), missed.list()))
		}
	}
	d.mu.Lock()
	changed := strings.Join(notes, "\n") != strings.Join(d.placeNotes, "\n")
	d.placeNotes = notes
	d.mu.Unlock()
	if changed {
		for _, n := range notes {
			slog.Warn("the organization's own places", "note", n)
		}
	}
}
