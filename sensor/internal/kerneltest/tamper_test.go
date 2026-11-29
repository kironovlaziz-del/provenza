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
