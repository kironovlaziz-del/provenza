// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// The organization's own places (docs/egress-lockdown.md, "The
// organization's own places"): paths a workload may neither open nor change,
// whatever its mode, beside the built-in ones (protect.go), or that are only
// observed so far. The server names them per workload, so one agent can be
// let in where the others are not.
//
// Like the agent's own rules they name paths as the agent sees them, and are
// looked up from the host and from inside every mount namespace the
// workload's processes run in, every ruleRefresh. A place that is not there
// yet is kept by its name in its directory: making it is refused too.
//
// Workloads with the same places share one set in the kernel: an
// organization-wide list costs the same for one agent and for a thousand.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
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
			fmt.Fprintf(&key, "%s %s\x00", pl.Mode, pl.Path)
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

var placeFlags = map[string]uint32{
	config.PlaceObserve: bpfobj.PWatch, config.PlaceProtect: bpfobj.PPlace, config.PlaceTrap: bpfobj.PTrap,
}

// What became of a place on this host (client.PlaceReport), best first.
const (
	placeHeld    = "held"        // found: in force
	placeWaiting = "waiting"     // not there yet, its directory is: making it is seen or refused
	placeAbsent  = "absent"      // nor is its directory: in force once it appears, within ruleRefresh
	placeFailed  = "failed"      // could not be looked up: NOT in force
	placeNoHook  = "unsupported" // this kernel cannot hold anyone to it
)

var placeRank = map[string]int{placeHeld: 4, placeWaiting: 3, placeFailed: 2, placeAbsent: 1}

// kernelPlaces: the sets as the kernel holds them, what became of each place,
// the observed ones by what they are on this host, and those that could not be looked up for another reason than not being
// there.
func kernelPlaces(sets []placeSet, host string, procs map[uint32][]int) (kern.Places, map[string]client.PlaceReport,
	watchedPlaces, missedPaths) {
	state := map[string]client.PlaceReport{}
	became := func(p, s string) {
		if placeRank[s] > placeRank[state[p].State] {
			state[p] = client.PlaceReport{Path: p, State: s}
		}
	}
	out := kern.Places{
		Sets:   map[uint32]uint32{},
		Inodes: map[bpfobj.WorkdirKey]uint32{},
		Names:  map[bpfobj.ExecNameKey]uint32{},
	}
	missed := missedPaths{}
	watched := watchedPlaces{sets: out.Sets, paths: map[bpfobj.WorkdirKey]string{}}
	for _, s := range sets {
		var pids []int
		for _, wid := range s.wids {
			out.Sets[wid] = s.id
			pids = append(pids, procs[wid]...)
		}
		for _, dir := range ruleRoots(host, pids) {
			root := openRoot(dir)
			for _, p := range s.places {
				flags := placeFlags[p.Mode]
				became(p.Path, placeAbsent)
				if k, err := root.stat(p.Path); err == nil {
					out.Inodes[bpfobj.WorkdirKey{Wid: s.id, Dev: k.Dev, Ino: k.Ino}] |= flags
					became(p.Path, placeHeld)
					watched.add(p, bpfobj.WorkdirKey{Wid: s.id, Dev: k.Dev, Ino: k.Ino})
				} else if dir == host && !notThere(err) {
					missed.add(p.Path, err)
				}
				if d, err := root.stat(filepath.Dir(p.Path)); err == nil {
					out.Names[bpfobj.ExecNameKey{Wid: s.id, Dev: d.Dev, Dir: d.Ino,
						Name: fnv1a(filepath.Base(p.Path))}] |= flags
					became(p.Path, placeWaiting)
				} else if dir == host && !notThere(err) {
					missed.add(p.Path, err)
				}
			}
			root.close()
		}
	}
	for p := range missed {
		became(p, placeFailed)
	}
	return out, state, watched, missed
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
	var state map[string]client.PlaceReport
	var watched watchedPlaces
	if len(sets) > 0 && len(d.kernel.Protect) != len(bpfobj.ProtectProgs) {
		notes = append(notes, placesNotHeld)
	}
	if len(d.kernel.Protect) > 0 {
		host, _ := hostRoot()
		var places kern.Places
		var missed missedPaths
		places, state, watched, missed = kernelPlaces(sets, host, d.governedProcs())
		if err := d.kernel.SetPlaces(places); err != nil {
			slog.Error("the organization's own places", "err", err)
			notes = append(notes, "the organization's own protected places are not all enforced: "+err.Error())
		}
		if len(missed) > 0 {
			notes = append(notes, fmt.Sprintf("%d of the organization's own protected place(s) could not be looked up, "+
				"so they are not protected: %s", len(missed), missed.list()))
		}
	}
	report := placeReports(sets, state, len(d.kernel.Protect) == len(bpfobj.ProtectProgs))
	d.mu.Lock()
	d.places, d.watched = report, watched
	changed := strings.Join(notes, "\n") != strings.Join(d.placeNotes, "\n")
	d.placeNotes = notes
	d.mu.Unlock()
	if changed {
		for _, n := range notes {
			slog.Warn("the organization's own places", "note", n)
		}
	}
}

// watchedPlaces: the observed places found on this host. An event names the
// file as its file system does - a symbolic link or a bind mount may lead
// there by another name - and people look for the path they gave.
type watchedPlaces struct {
	sets  map[uint32]uint32 // workload -> set
	paths map[bpfobj.WorkdirKey]string
}

func (w watchedPlaces) add(p config.Place, k bpfobj.WorkdirKey) {
	if p.Mode == config.PlaceObserve {
		w.paths[k] = p.Path
	}
}

// watchedPath: the observed place an event is about, as the policy names it.
func (d *Daemon) watchedPath(e bpfobj.FileEvent) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.watched.paths[bpfobj.WorkdirKey{Wid: d.watched.sets[e.Wid], Dev: e.Dev, Ino: e.Ino}]
	return p, ok
}

// placeReports: every place of the policy once, sorted, with what became of it.
func placeReports(sets []placeSet, state map[string]client.PlaceReport, held bool) []client.PlaceReport {
	seen := map[string]client.PlaceReport{}
	for _, s := range sets {
		for _, p := range s.places {
			r, ok := state[p.Path]
			if !ok || !held {
				r = client.PlaceReport{Path: p.Path, State: placeNoHook}
			}
			seen[p.Path] = r
		}
	}
	out := make([]client.PlaceReport, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// placesToSend / placesDelivered: like the host's units (units.go) - with the
// heartbeat when they changed, and every unitsResend.
func (d *Daemon) placesToSend(now time.Time) (*[]client.PlaceReport, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.places == nil {
		return nil, ""
	}
	b, _ := json.Marshal(d.places)
	key := string(b)
	if key == d.placesSent && now.Sub(d.placesSentAt) < unitsResend {
		return nil, ""
	}
	p := append([]client.PlaceReport{}, d.places...)
	return &p, key
}

func (d *Daemon) placesDelivered(key string, now time.Time) {
	if key == "" {
		return
	}
	d.mu.Lock()
	d.placesSent, d.placesSentAt = key, now
	d.mu.Unlock()
}
