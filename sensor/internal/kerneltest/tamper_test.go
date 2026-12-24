// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package kerneltest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
	"github.com/kironovlaziz-del/provenza/sensor/internal/kern"
	"golang.org/x/sys/unix"
)

// The test binary run again as a process in a governed cgroup: it tries one
// way out and exits 0 when the kernel refused it with EPERM, 1 when it got
// through, 2 on anything else.
const tamperHelperEnv = "PROVENZA_TAMPER_HELPER"

func init() {
	mode := os.Getenv(tamperHelperEnv)
	if mode == "" {
		return
	}
	err := tamperTry(mode, os.Getenv("PROVENZA_TAMPER_ARG"))
	switch {
	case errors.Is(err, syscall.EPERM):
		os.Exit(0)
	case err == nil:
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, mode+":", err)
		os.Exit(2)
	}
}

func tamperTry(mode, arg string) error {
	switch mode {
	case "move": // into another cgroup: arg is its cgroup.procs
		return os.WriteFile(arg, []byte(strconv.Itoa(os.Getpid())), 0o644)
	case "mkdir": // a cgroup of its own, outside: arg is a new directory in cgroupfs
		return os.Mkdir(arg, 0o755)
	case "bpf": // BPF_PROG_GET_NEXT_ID: walk the loaded programs
		attr := [12]uint32{}
		_, _, errno := syscall.Syscall(unix.SYS_BPF, 11, uintptr(unsafe.Pointer(&attr[0])), unsafe.Sizeof(attr))
		if errno != 0 {
			return errno
		}
		return nil
	case "signal": // the sensor (here: the test process); SIGURG is harmless to it
		pid, _ := strconv.Atoi(arg)
		return syscall.Kill(pid, syscall.SIGURG)
	case "write": // a new file in a protected directory
		return os.WriteFile(arg, []byte("x"), 0o644)
	case "read": // a protected secret
		_, err := os.ReadFile(arg)
		return err
	case "remove": // a protected file
		return os.Remove(arg)
	case "mount":
		return syscall.Mount("tmpfs", arg, "tmpfs", 0, "")
	}
	return fmt.Errorf("unknown mode %q", mode)
}

// A governed process cannot leave its cgroup, use bpf() or signal the sensor.
func TestTamperHooks(t *testing.T) {
	e := setup(t)
	if len(e.k.Tamper) != len(bpfobj.TamperProgs) {
		t.Skipf("tamper hooks not all in force here (%v): %v", e.k.Tamper, e.k.Notes)
	}
	e.applyPolicy(40, bpfobj.ModeObserve, bpfobj.DNSOff, nil) // refused in observe mode too
	dir := filepath.Join(e.testDir, "tamper")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	id, err := cgroups.ID(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.govern(id, 40)
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)

	outside := filepath.Join(e.testDir, "cgroup.procs")
	cases := []struct{ mode, arg string }{
		{"move", outside},
		{"mkdir", filepath.Join(e.testDir, "escaped")},
		{"bpf", ""},
		{"signal", strconv.Itoa(os.Getpid())},
	}
	for _, c := range cases {
		cmd := exec.Command(os.Args[0], "-test.run", "^$")
		cmd.Env = append(os.Environ(), tamperHelperEnv+"="+c.mode, "PROVENZA_TAMPER_ARG="+c.arg)
		// started straight into the governed cgroup (clone3 by this process,
		// which is the "sensor" here and so not held)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		code := 0
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		if code != 0 {
			t.Errorf("%s: exit %d (0: refused, 1: got through): %s", c.mode, code, out)
		}
	}
	_ = os.Remove(filepath.Join(e.testDir, "escaped"))

	kinds := map[uint8]bool{}
	for _, ev := range e.readEvents(500 * time.Millisecond) {
		if ev.Wid == 40 && ev.Action == bpfobj.ActBlocked {
			kinds[ev.Kind] = true
		}
	}
	for _, k := range []uint8{bpfobj.KindCgroupWrite, bpfobj.KindBPF, bpfobj.KindSignal} {
		if !kinds[k] {
			t.Errorf("no blocked event of kind %d (got %v)", k, kinds)
		}
	}
}

// A governed process cannot change, read or mount over the protected places.
func TestProtectedPlaces(t *testing.T) {
	e := setup(t)
	if len(e.k.Protect) != len(bpfobj.ProtectProgs) {
		t.Skipf("the protect hooks are not all in force here (%v): %v", e.k.Protect, e.k.Notes)
	}
	e.applyPolicy(41, bpfobj.ModeObserve, bpfobj.DNSOff, nil) // refused in observe mode too
	dir := filepath.Join(e.testDir, "protect")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	id, err := cgroups.ID(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.govern(id, 41)

	tmp := t.TempDir()
	cron := filepath.Join(tmp, "cron.d")
	secret := filepath.Join(tmp, "shadow")
	plain := filepath.Join(tmp, "plain")
	for _, d := range []string{cron, plain} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(secret, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cron, "old"), []byte("o"), 0o644); err != nil {
		t.Fatal(err)
	}
	inodes := map[bpfobj.InodeKey]uint32{inodeKey(t, cron): bpfobj.PWrite, inodeKey(t, secret): bpfobj.PRead | bpfobj.PWrite}
	if err := e.k.SetProtections(inodes, map[bpfobj.NameKey]uint32{}); err != nil {
		t.Fatal(err)
	}

	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	for _, c := range []struct {
		mode, arg string
		refused   bool
	}{
		{"write", filepath.Join(cron, "job"), true},
		{"remove", filepath.Join(cron, "old"), true},
		{"read", secret, true},
		{"mount", plain, true},
		{"write", filepath.Join(plain, "fine"), false},
	} {
		cmd := exec.Command(os.Args[0], "-test.run", "^$")
		cmd.Env = append(os.Environ(), tamperHelperEnv+"="+c.mode, "PROVENZA_TAMPER_ARG="+c.arg)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		out, err := cmd.CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		if want := map[bool]int{true: 0, false: 1}[c.refused]; code != want {
			t.Errorf("%s %s: exit %d, want %d (0: refused, 1: allowed): %s", c.mode, c.arg, code, want, out)
		}
	}
}

func inodeKey(t *testing.T, p string) bpfobj.InodeKey {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return bpfobj.InodeKey{Dev: unix.Major(st.Dev)<<20 | unix.Minor(st.Dev), Ino: st.Ino}
}

// The agent's own write rules: enforce refuses a change outside the allowed
// directories, and only there.
func TestTheAgentsWriteRules(t *testing.T) {
	e := setup(t)
	if len(e.k.Protect) != len(bpfobj.ProtectProgs) {
		t.Skipf("the protect hooks are not all in force here (%v): %v", e.k.Protect, e.k.Notes)
	}
	e.applyPolicy(42, bpfobj.ModeObserve, bpfobj.DNSOff, nil)
	dir := filepath.Join(e.testDir, "rules")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	id, err := cgroups.ID(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.govern(id, 42)

	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "allowed")
	other := filepath.Join(tmp, "other")
	for _, d := range []string{allowed, other} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	k := inodeKey(t, allowed)
	if err := e.k.SetFileRules(kern.FileRules{
		Cfg:   map[uint32]bpfobj.FileCfg{42: {Files: bpfobj.RulesEnforce, Exec: bpfobj.RulesOff}},
		Write: map[bpfobj.WorkdirKey]uint8{{Wid: 42, Dev: k.Dev, Ino: k.Ino}: 1},
		Exec:  map[bpfobj.WorkdirKey]uint8{},
		Names: map[bpfobj.ExecNameKey]uint8{},
	}); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	for _, c := range []struct {
		arg     string
		refused bool
	}{
		{filepath.Join(allowed, "fine"), false},
		{filepath.Join(allowed, "fine"), false}, // opened again for writing
		{filepath.Join(other, "no"), true},
	} {
		cmd := exec.Command(os.Args[0], "-test.run", "^$")
		cmd.Env = append(os.Environ(), tamperHelperEnv+"=write", "PROVENZA_TAMPER_ARG="+c.arg)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		out, err := cmd.CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 0, false: 1}[c.refused]; code != want {
			t.Errorf("write %s: exit %d, want %d (0: refused, 1: allowed): %s", c.arg, code, want, out)
		}
	}
}

// The organization's own places: refused to the workloads held to them, in
// observe mode too, and to nobody else.
func TestTheOrganizationsOwnPlaces(t *testing.T) {
	e := setup(t)
	if len(e.k.Protect) != len(bpfobj.ProtectProgs) {
		t.Skipf("the protect hooks are not all in force here (%v): %v", e.k.Protect, e.k.Notes)
	}
	if err := e.k.ApplyPolicy([]kern.Workload{{ID: 43, Mode: bpfobj.ModeObserve}, {ID: 44, Mode: bpfobj.ModeObserve}}); err != nil {
		t.Fatal(err)
	}
	fds := map[uint32]int{}
	for wid, name := range map[uint32]string{43: "held", 44: "let-in"} {
		dir := filepath.Join(e.testDir, name)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(dir) })
		id, err := cgroups.ID(dir)
		if err != nil {
			t.Fatal(err)
		}
		e.govern(id, wid)
		fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		fds[wid] = fd
	}

	tmp := t.TempDir()
	finance, bait := filepath.Join(tmp, "finance"), filepath.Join(tmp, "bait")
	if err := os.MkdirAll(filepath.Join(finance, "2026"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(finance, "2026", "q3")
	for _, f := range []string{report, bait, filepath.Join(tmp, "plain")} {
		if err := os.WriteFile(f, []byte("s"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(report, link); err != nil {
		t.Fatal(err)
	}
	watched := filepath.Join(tmp, "watched")
	if err := os.MkdirAll(filepath.Join(watched, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watched, "deep", "file"), []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := inodeKey(t, watched)
	f, b, parent := inodeKey(t, finance), inodeKey(t, bait), inodeKey(t, tmp)
	const set = 9
	name := func(s string) uint64 { return kern.PathHash(s) } // FNV-1a 64, as the kernel's
	if err := e.k.SetPlaces(kern.Places{
		Sets: map[uint32]uint32{43: set},
		Inodes: map[bpfobj.WorkdirKey]uint32{
			{Wid: set, Dev: f.Dev, Ino: f.Ino}: bpfobj.PPlace, {Wid: set, Dev: b.Dev, Ino: b.Ino}: bpfobj.PTrap,
			{Wid: set, Dev: w.Dev, Ino: w.Ino}: bpfobj.PWatch},
		Names: map[bpfobj.ExecNameKey]uint32{
			{Wid: set, Dev: parent.Dev, Dir: parent.Ino, Name: name("later")}: bpfobj.PPlace},
	}); err != nil {
		t.Fatal(err)
	}
	try := func(wid uint32, mode, arg string) int {
		cmd := exec.Command(os.Args[0], "-test.run", "^$")
		cmd.Env = append(os.Environ(), tamperHelperEnv+"="+mode, "PROVENZA_TAMPER_ARG="+arg)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fds[wid]}
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ee.ExitCode() == 2 {
				t.Errorf("%s %s: %s", mode, arg, out)
			}
			return ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	for _, c := range []struct{ mode, path string }{
		{"read", report}, {"read", link}, {"write", report}, {"write", filepath.Join(finance, "new")},
		{"remove", report}, {"read", bait}, {"remove", bait}, {"write", filepath.Join(tmp, "later")},
	} {
		if code := try(43, c.mode, c.path); code != 0 {
			t.Errorf("held: %s %s went through (exit %d)", c.mode, c.path, code)
		}
	}
	if code := try(43, "read", filepath.Join(tmp, "plain")); code != 1 {
		t.Errorf("held: a file outside the places was refused (exit %d)", code)
	}
	// a place that is only observed: nothing refused, and the event names the place
	for _, c := range []struct{ mode, path string }{
		{"read", filepath.Join(watched, "deep", "file")}, {"write", filepath.Join(watched, "new")}} {
		if code := try(43, c.mode, c.path); code != 1 {
			t.Errorf("observed: %s %s was refused (exit %d)", c.mode, c.path, code)
		}
	}
	kinds := map[uint8]int{}
	observed := map[string]int{}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		e.rb.SetDeadline(time.Now().Add(100 * time.Millisecond))
		rec, err := e.rb.Read()
		if err != nil {
			continue
		}
		if len(rec.RawSample) > 8 && rec.RawSample[0] == bpfobj.EvFile {
			if rec.RawSample[1] == bpfobj.ActObserved {
				name := rec.RawSample[unsafe.Offsetof(bpfobj.FileEvent{}.Names):]
				observed[string(name[:bytes.IndexByte(name, 0)])]++
				continue
			}
			kinds[rec.RawSample[2]]++
		}
	}
	if kinds[bpfobj.KindPlace] == 0 || kinds[bpfobj.KindTrap] == 0 || len(kinds) != 2 {
		t.Errorf("reported kinds %v, want only %d and %d", kinds, bpfobj.KindPlace, bpfobj.KindTrap)
	}
	if observed["watched"] == 0 || len(observed) != 1 {
		t.Errorf("observed events name %v, want the place itself", observed)
	}
	// the workload that is let in: the same files, no refusal
	for _, c := range []struct{ mode, path string }{{"read", report}, {"write", filepath.Join(finance, "new")}, {"read", bait}} {
		if code := try(44, c.mode, c.path); code != 1 {
			t.Errorf("let in: %s %s was refused (exit %d)", c.mode, c.path, code)
		}
	}
}
