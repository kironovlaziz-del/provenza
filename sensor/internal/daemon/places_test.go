// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func place(path string, trap bool) config.Place {
	if trap {
		return config.Place{Path: path, Mode: config.PlaceTrap}
	}
	return config.Place{Path: path, Mode: config.PlaceProtect}
}

func TestWorkloadsWithTheSamePlacesShareASet(t *testing.T) {
	a, b := place("/srv/finance", false), place("/srv/bait", true)
	p := &config.Policy{Workloads: []config.Workload{
		{ID: 1, Places: []config.Place{a, b}}, {ID: 2, Places: []config.Place{b, a, a}}, // the same, in another order
		{ID: 3, Places: []config.Place{b}}, {ID: 4},
		{ID: 5, Places: []config.Place{place("/srv/bait", false)}}, // the same path, not a trap
	}}
	sets := placeSets(p)
	of := map[uint32]uint32{}
	for _, s := range sets {
		if s.id == 0 {
			t.Fatal("0 is no set")
		}
		for _, w := range s.wids {
			of[w] = s.id
		}
	}
	if len(sets) != 3 || of[1] != of[2] || of[1] == of[3] || of[3] == of[5] || of[4] != 0 {
		t.Fatalf("%+v", sets)
	}
	if again := placeSets(p); !reflect.DeepEqual(again, sets) {
		t.Fatalf("not the same twice: %+v %+v", sets, again)
	}
}

func TestPlacesAreKeptByInodeAndByName(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "srv/finance"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("finance", filepath.Join(root, "srv/link")); err != nil {
		t.Fatal(err)
	}
	sets := placeSets(&config.Policy{Workloads: []config.Workload{{ID: 7, Places: []config.Place{
		place("/srv/finance", false), place("/srv/later", true), place("/nowhere/at/all", false),
		{Path: "/srv/link", Mode: config.PlaceObserve}}}}})
	k, state, watched, missed := kernelPlaces(sets, root, nil)
	id := sets[0].id
	srv, _, _ := statKey(filepath.Join(root, "srv"))
	fin, _, _ := statKey(filepath.Join(root, "srv/finance"))
	if k.Sets[7] != id || len(missed) != 0 {
		t.Fatalf("%v %v", k.Sets, missed)
	}
	want := []client.PlaceReport{{Path: "/nowhere/at/all", State: "absent"}, {Path: "/srv/finance", State: "held"},
		{Path: "/srv/later", State: "waiting"}, {Path: "/srv/link", State: "held"}}
	if got := placeReports(sets, state, true); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v, want %+v", got, want)
	}
	// an event on what the link leads to is reported under the path people named
	d := &Daemon{watched: watched}
	e := fileEvent(bpfobj.KindPlace, bpfobj.ActObserved, bpfobj.FileComplete, "finance", "srv")
	e.Dev, e.Ino = fin.Dev, fin.Ino
	if v, _ := d.fileReport(e, time.Now()); v.DstName == nil || *v.DstName != "/srv/link" {
		t.Fatalf("%+v", v)
	}
	for _, r := range placeReports(sets, state, false) {
		if r.State != "unsupported" {
			t.Fatalf("a kernel without the hooks: %+v", r)
		}
	}
	if want := map[bpfobj.WorkdirKey]uint32{{Wid: id, Dev: fin.Dev, Ino: fin.Ino}: bpfobj.PPlace | bpfobj.PWatch}; !reflect.DeepEqual(k.Inodes, want) {
		t.Fatalf("inodes %v, want %v", k.Inodes, want)
	}
	if want := map[bpfobj.ExecNameKey]uint32{
		{Wid: id, Dev: srv.Dev, Dir: srv.Ino, Name: fnv1a("finance")}: bpfobj.PPlace,
		{Wid: id, Dev: srv.Dev, Dir: srv.Ino, Name: fnv1a("later")}:   bpfobj.PTrap,
		{Wid: id, Dev: srv.Dev, Dir: srv.Ino, Name: fnv1a("link")}:    bpfobj.PWatch,
	}; !reflect.DeepEqual(k.Names, want) {
		t.Fatalf("names %v, want %v", k.Names, want)
	}
}

// The server may add a place or make one stricter; it cannot take a signed one away or loosen it.
func TestSignedPlacesStand(t *testing.T) {
	signed := map[uint32]config.Workload{1: {ID: 1, Mode: "observe", DNS: "any", Places: []config.Place{
		place("/srv/finance", false), place("/srv/bait", true), place("/srv/hr", false)}}}
	server := &config.Policy{Workloads: []config.Workload{{ID: 1, Mode: "observe", DNS: "any", Places: []config.Place{
		place("/srv/bait", false), place("/srv/new", false), {Path: "/srv/hr", Mode: config.PlaceObserve}}}}}
	eff, _ := constrain(server, signed)
	want := []config.Place{place("/srv/bait", true), place("/srv/finance", false), place("/srv/hr", false), place("/srv/new", false)}
	if got := eff.Workloads[0].Places; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// A refused touch of a protected path is reported once a minute per path; a
// trap every time.
func TestReportsOfPlaces(t *testing.T) {
	d := &Daemon{}
	now := time.Now()
	e := fileEvent(bpfobj.KindPlace, bpfobj.ActBlocked, 0, "q3.xlsx", "finance", "srv")
	v, ok := d.fileReport(e, now)
	if !ok || v.Kind != "protected_path" || v.DstName == nil {
		t.Fatalf("%+v %v", v, ok)
	}
	if _, ok := d.fileReport(e, now.Add(time.Second)); ok {
		t.Fatal("reported twice in a second")
	}
	e.Kind = bpfobj.KindTrap
	for i := 0; i < 2; i++ {
		if v, ok := d.fileReport(e, now); !ok || v.Kind != "trap" {
			t.Fatalf("%+v %v", v, ok)
		}
	}
}

// The states go with a heartbeat when they changed, not with every one.
func TestPlacesAreSentWhenTheyChange(t *testing.T) {
	d := &Daemon{}
	now := time.Now()
	if p, _ := d.placesToSend(now); p != nil {
		t.Fatal("nothing looked up yet")
	}
	d.places = []client.PlaceReport{}
	p, key := d.placesToSend(now)
	if p == nil || len(*p) != 0 {
		t.Fatal("none: said once, so the server drops what it had")
	}
	d.placesDelivered(key, now)
	if p, _ := d.placesToSend(now.Add(time.Minute)); p != nil {
		t.Fatal("sent again without a change")
	}
	d.places = []client.PlaceReport{{Path: "/srv/finance", State: "held"}}
	if p, _ := d.placesToSend(now.Add(time.Minute)); p == nil || len(*p) != 1 {
		t.Fatal("a change is sent")
	}
}
