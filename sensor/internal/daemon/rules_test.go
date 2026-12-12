// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

func fileEvent(kind, action uint8, flags uint8, names ...string) bpfobj.FileEvent {
	e := bpfobj.FileEvent{Kind: kind, Action: action, Wid: 7, Flags: flags, Depth: uint8(len(names))}
	for i, n := range names {
		copy(e.Names[i][:], n)
	}
	return e
}

func TestAFileEventsPathWithinItsFileSystem(t *testing.T) {
	e := fileEvent(bpfobj.KindWrite, bpfobj.ActBlocked, bpfobj.FileComplete, "job", "cron.d", "etc")
	e.Names[0][5] = 'x' // left over after the name's NUL
	if p, exact := fsPath(e); p != "/etc/cron.d/job" || !exact {
		t.Fatalf("%q %v", p, exact)
	}
	e.Flags = 0 // did not reach the root
	if _, exact := fsPath(e); exact {
		t.Fatal("not to the root: not exact")
	}
	e.Flags = bpfobj.FileComplete | bpfobj.FileCut
	if _, exact := fsPath(e); exact {
		t.Fatal("a cut name: not exact")
	}
	if p, exact := fsPath(fileEvent(bpfobj.KindWrite, bpfobj.ActBlocked, bpfobj.FileComplete)); p != "/" || !exact {
		t.Fatalf("the root itself: %q", p)
	}
}

func TestThePathTheAgentSees(t *testing.T) {
	dir := t.TempDir()
	info := filepath.Join(dir, "mountinfo")
	body := "22 1 254:0 / / rw - ext4 /dev/vda rw\n" +
		"30 22 254:16 / /home rw - ext4 /dev/vdb rw\n" +
		"31 22 254:0 /var/lib/docker/volumes/v/_data /data rw - ext4 /dev/vda rw\n" +
		`32 22 0:52 / /mnt/with\040space rw - tmpfs tmpfs rw` + "\n" +
		"bad line\n"
	if err := os.WriteFile(info, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	mounts := readMountinfo(info)
	dev := func(major, minor uint32) uint32 { return major<<20 | minor }
	for _, c := range []struct {
		fs   string
		dev  uint32
		want string
	}{
		{"/etc/cron.d", dev(254, 0), "/etc/cron.d"},
		{"/alice/project", dev(254, 16), "/home/alice/project"},
		{"/var/lib/docker/volumes/v/_data/x", dev(254, 0), "/data/x"},
		{"/f", dev(0, 52), "/mnt/with space/f"},
	} {
		if got, ok := agentPath(c.fs, c.dev, mounts); !ok || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.fs, got, ok, c.want)
		}
	}
	if _, ok := agentPath("/x", dev(8, 1), mounts); ok {
		t.Error("a file system not mounted here")
	}
}

func TestAnObservedWriteBecomesADirectoryWorthAllowing(t *testing.T) {
	for dir, want := range map[string]string{
		"/home/agent/project/src/deep/er":  "/home/agent/project",
		"/home/agent/project":              "/home/agent/project",
		"/tmp/tmp.x81/a":                   "/tmp",
		"/var/tmp/q":                       "/var/tmp",
		"/run/user/1000/app/x":             "/run/user/1000",
		"/home/agent/.cache/pip/http/v2/a": "/home/agent/.cache/pip",
		"/srv/out":                         "/srv/out",
	} {
		if got := observedDir(dir, "/home/agent/project"); got != want {
			t.Errorf("%s: %s, want %s", dir, got, want)
		}
	}
	if got := observedDir("/a/b", "/"); got != "/a/b" {
		t.Errorf("a working directory of / names nothing: %s", got)
	}
}

func TestTheSameReportGoesOnceAMinute(t *testing.T) {
	var s seenReports
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	if ok, n := s.take("k", now); !ok || n != 1 {
		t.Fatal("first")
	}
	for i := 0; i < 3; i++ {
		if ok, _ := s.take("k", now.Add(time.Second)); ok {
			t.Fatal("held back within the minute")
		}
	}
	if ok, n := s.take("k", now.Add(observedGap)); !ok || n != 4 {
		t.Fatalf("after the minute: %v %d, want it with the 3 held back", ok, n)
	}
	if ok, _ := s.take("other", now); !ok {
		t.Fatal("another report")
	}
}

func TestTheRulesBecomeInodes(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{work, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prog := filepath.Join(bin, "tool")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &config.Policy{Workloads: []config.Workload{
		{ID: 7, FilesMode: config.RulesEnforce, ExecMode: config.RulesObserve,
			WriteAllow: []string{work, filepath.Join(dir, "missing")}, ExecAllow: []string{prog}},
		{ID: 8},                             // no rules
		{ID: 9, FilesMode: config.RulesOff}, // off
		{ID: config.ReservedWorkloads + 1, FilesMode: config.RulesEnforce}, // the sensor's own
	}}
	r, missed := fileRules(p, map[uint32][]int{7: {os.Getpid()}})
	if len(r.Cfg) != 1 || r.Cfg[7] != (bpfobj.FileCfg{Files: bpfobj.RulesEnforce, Exec: bpfobj.RulesObserve}) {
		t.Fatalf("cfg %v", r.Cfg)
	}
	wk, _, _ := statKey(work)
	pk, _, _ := statKey(prog)
	bk, _, _ := statKey(bin)
	if len(r.Write) != 1 || r.Write[bpfobj.WorkdirKey{Wid: 7, Dev: wk.Dev, Ino: wk.Ino}] != 1 {
		t.Fatalf("write %v", r.Write)
	}
	if len(r.Exec) != 1 || r.Exec[bpfobj.WorkdirKey{Wid: 7, Dev: pk.Dev, Ino: pk.Ino}] != 1 {
		t.Fatalf("exec %v", r.Exec)
	}
	if r.Names[bpfobj.ExecNameKey{Wid: 7, Dev: bk.Dev, Dir: bk.Ino, Name: fnv1a("tool")}] != 1 {
		t.Fatalf("names %v: a program is also kept by its name, so an update keeps its place", r.Names)
	}
	if len(missed) != 1 || missed[7][filepath.Join(dir, "missing")] != "not found" {
		t.Fatalf("an allowed directory that is not there allows nothing, and is reported: %v", missed)
	}
	host, _ := hostRoot()
	if roots := ruleRoots(host, []int{os.Getpid()}); len(roots) != 1 || roots[0] != host {
		t.Fatalf("a process in the host's mount namespace adds no root: %v", roots)
	}
}

func TestASignedReleaseHoldsTheRules(t *testing.T) {
	// a release that names no rules holds nothing
	if m, l := stricterRules("enforce", []string{"/a"}, "", nil, underAny); m != "enforce" || len(l) != 1 {
		t.Fatalf("%s %v", m, l)
	}
	// signed enforce: the server may narrow, not widen
	m, l := stricterRules("enforce", []string{"/a/b", "/c"}, "enforce", []string{"/a"}, underAny)
	if m != "enforce" || len(l) != 1 || l[0] != "/a/b" {
		t.Fatalf("%s %v", m, l)
	}
	// the server loosens to observe: the signed rules stand
	m, l = stricterRules("observe", nil, "enforce", []string{"/a"}, underAny)
	if m != "enforce" || len(l) != 1 || l[0] != "/a" {
		t.Fatalf("%s %v", m, l)
	}
	// programs: exactly the signed ones
	_, l = stricterRules("enforce", []string{"/bin/sh", "/bin/curl"}, "enforce", []string{"/bin/sh"}, inList)
	if len(l) != 1 || l[0] != "/bin/sh" {
		t.Fatalf("%v", l)
	}
}

func TestThePolicyChecksTheRules(t *testing.T) {
	base := func(w config.Workload) *config.Policy {
		w.ID, w.Name, w.Mode, w.DNS = 1, "a", "observe", "off"
		return &config.Policy{Schema: 1, Version: "1", Workloads: []config.Workload{w}}
	}
	if err := base(config.Workload{FilesMode: "enforce", WriteAllow: []string{"/home/a"}, ExecAllow: []string{"/bin/sh"}}).Check(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []config.Workload{
		{FilesMode: "strict"},
		{ExecMode: "on"},
		{WriteAllow: []string{"relative/dir"}},
		{WriteAllow: []string{"/a/../b"}},
		{ExecAllow: []string{"/bin/"}},
	} {
		if err := base(w).Check(); err == nil {
			t.Errorf("%+v: accepted", w)
		}
	}
}
