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
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func place(path string, trap bool) config.Place { return config.Place{Path: path, Trap: trap} }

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
	sets := placeSets(&config.Policy{Workloads: []config.Workload{{ID: 7, Places: []config.Place{
		place("/srv/finance", false), place("/srv/later", true), place("/nowhere/at/all", false)}}}})
	k, missed := kernelPlaces(sets, root, nil)
	id := sets[0].id
	srv, _, _ := statKey(filepath.Join(root, "srv"))
	fin, _, _ := statKey(filepath.Join(root, "srv/finance"))
	if k.Sets[7] != id || len(missed) != 0 {
		t.Fatalf("%v %v", k.Sets, missed)
	}
	if want := map[bpfobj.WorkdirKey]uint32{{Wid: id, Dev: fin.Dev, Ino: fin.Ino}: bpfobj.PPlace}; !reflect.DeepEqual(k.Inodes, want) {
		t.Fatalf("inodes %v, want %v", k.Inodes, want)
	}
	if want := map[bpfobj.ExecNameKey]uint32{
		{Wid: id, Dev: srv.Dev, Dir: srv.Ino, Name: fnv1a("finance")}: bpfobj.PPlace,
		{Wid: id, Dev: srv.Dev, Dir: srv.Ino, Name: fnv1a("later")}:   bpfobj.PTrap,
	}; !reflect.DeepEqual(k.Names, want) {
		t.Fatalf("names %v, want %v", k.Names, want)
	}
}

// The server may add a place or make one a trap; it cannot take a signed one away.
func TestSignedPlacesStand(t *testing.T) {
	signed := map[uint32]config.Workload{1: {ID: 1, Mode: "observe", DNS: "any", Places: []config.Place{
		place("/srv/finance", false), place("/srv/bait", true)}}}
	server := &config.Policy{Workloads: []config.Workload{{ID: 1, Mode: "observe", DNS: "any", Places: []config.Place{
		place("/srv/bait", false), place("/srv/new", false)}}}}
	eff, _ := constrain(server, signed)
	want := []config.Place{place("/srv/bait", true), place("/srv/finance", false), place("/srv/new", false)}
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
