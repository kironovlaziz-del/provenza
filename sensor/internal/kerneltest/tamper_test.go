// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package kerneltest

import (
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
