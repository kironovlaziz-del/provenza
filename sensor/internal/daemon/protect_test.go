// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"golang.org/x/sys/unix"
)

func TestTheProtectedPlacesNameEveryHome(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"alice:x:1000:1000::/home/alice:/bin/bash\n" +
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n" +
		"agent:x:1001:1001::/srv/agent:/bin/sh\n" +
		"broken line\n"
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	h := protectHost{root: root}
	if got := strings.Join(h.homes(), ","); got != "/root,/home/alice,/srv/agent" {
		t.Fatalf("homes %s", got)
	}
	have := map[string]uint32{}
	for _, r := range h.rules() {
		have[r.path] = r.flags
	}
	for p, want := range map[string]uint32{
		"/home/alice/.ssh":      prw,
		"/srv/agent/.aws":       prw,
		"/root/.config/systemd": pw,
		"/etc/shadow":           prw,
		"/etc/cron.d":           pw,
		"/etc/provenza-sensor":  prw,
		"/run/docker.sock":      pc,
	} {
		if have[p] != want {
			t.Errorf("%s: %d, want %d", p, have[p], want)
		}
	}
	if have["/run/dbus/system_bus_socket"] != pc|bpfobj.PRootOnly {
		t.Error("the D-Bus system bus: for root only")
	}
	if _, ok := have["/usr/sbin/.ssh"]; ok {
		t.Error("a system account's home is not a person's")
	}
}

func TestProtectedPlacesBecomeInodesAndNames(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"etc/cron.d", "run", "home/alice/.ssh"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/shadow"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, "run/docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h := protectHost{root: root}
	inodes, names := h.resolve([]protectRule{
		{"/etc/cron.d", pw},
		{"/etc/shadow", prw},
		{"/etc/ld.so.preload", pw}, // not there: its name in /etc
		{"/run/docker.sock", pc},
		{"/home/alice/.ssh", prw},
		{"/not/there/at/all", pw},
	})
	key := func(p string) bpfobj.InodeKey {
		k, _, err := statKey(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	name := func(dir, base string) bpfobj.NameKey {
		d := key(dir)
		return bpfobj.NameKey{Dev: d.Dev, Dir: d.Ino, Name: fnv1a(base)}
	}
	if inodes[key("etc/cron.d")] != pw || inodes[key("etc/shadow")] != prw || inodes[key("run/docker.sock")] != pc ||
		inodes[key("home/alice/.ssh")] != prw {
		t.Fatalf("inodes %v", inodes)
	}
	if len(inodes) != 4 {
		t.Fatalf("%d inodes, want 4", len(inodes))
	}
	if names[name("etc", "shadow")] != prw || names[name("etc", "ld.so.preload")] != pw ||
		names[name("etc", "cron.d")] != pw || names[name("home/alice", ".ssh")] != prw {
		t.Fatalf("names %v", names)
	}
	if _, ok := names[name("run", "docker.sock")]; ok {
		t.Error("a socket is matched by its inode only")
	}
	if names[bpfobj.NameKey{Name: fnv1a(".env")}] != bpfobj.PRead|bpfobj.PWorkdir {
		t.Error(".env is protected anywhere, but in the working directory")
	}
}

func TestTheKernelsDevAndNameHash(t *testing.T) {
	// stat's st_dev (glibc's encoding) to the kernel's dev_t (major << 20 | minor)
	if got := kdev(&syscall.Stat_t{Dev: unix.Mkdev(259, 3)}); got != 259<<20|3 {
		t.Fatalf("dev %x", got)
	}
	// FNV-1a 64 of "a", as sensor.bpf.c computes it
	if fnv1a("a") != 0xaf63dc4c8601ec8c {
		t.Fatalf("fnv1a %x", fnv1a("a"))
	}
}

func TestAWorkloadsWorkingDirectoryIsItsProcesses(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	got := workdirs(map[uint32][]int{7: {os.Getpid(), 999999999}})
	want, _, err := statKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[bpfobj.WorkdirKey{Wid: 7, Dev: want.Dev, Ino: want.Ino}] != 1 {
		t.Fatalf("workdirs %v, want %v", got, want)
	}
	t.Chdir("/")
	if got := workdirs(map[uint32][]int{7: {os.Getpid()}}); len(got) != 0 {
		t.Fatalf("a process at its root names no working directory: %v", got)
	}
}

func TestAFileEventsPath(t *testing.T) {
	var e bpfobj.FileEvent
	for i, n := range []string{"job", "cron.d", "etc"} {
		copy(e.Names[i][:], n)
	}
	e.Names[0][5] = 'x' // left over after the name's NUL
	e.Depth = 3
	if got := filePath(e); got != "/etc/cron.d/job" {
		t.Fatalf("%q", got)
	}
	e.Depth = bpfobj.FileNames
	for i := 3; i < bpfobj.FileNames; i++ {
		copy(e.Names[i][:], "d")
	}
	if got := filePath(e); !strings.HasPrefix(got, "…/d/") {
		t.Fatalf("a deeper path is marked: %q", got)
	}
	e.Depth = 0
	if filePath(e) != "" {
		t.Fatal("no names: no path")
	}
}
