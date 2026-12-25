// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
)

// Freezing and killing real processes in a real cgroup (root, cgroup v2;
// PROVENZA_SENSOR_KERNEL_TESTS=1, PROVENZA_CGROUP_ROOT: where cgroup v2 is).
func TestFreezeAndKillRealProcesses(t *testing.T) {
	if os.Getenv("PROVENZA_SENSOR_KERNEL_TESTS") != "1" {
		t.Skip("set PROVENZA_SENSOR_KERNEL_TESTS=1 (as root) to run kernel tests")
	}
	root := os.Getenv("PROVENZA_CGROUP_ROOT")
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	rel := fmt.Sprintf("provenza-contain-test-%d", rand.Int63())
	dir := filepath.Join(root, rel)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("0"), 0)
		_ = os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0)
		time.Sleep(100 * time.Millisecond)
		_ = os.Remove(dir)
	})
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	cmd := exec.Command("sleep", "300")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	c := newContainment(root, t.TempDir(), nil)
	gov := map[uint32][]string{9: {rel}}
	c.apply(map[uint32]string{9: config.ProcessesFreeze}, gov, plainHost)
	waitFor(t, func() bool { return cgroupEvent(dir, "frozen") == "1" }, "frozen")
	if st := procState(cmd.Process.Pid); st == "" {
		t.Fatal("the process is gone after a freeze")
	}

	c.apply(map[uint32]string{9: config.ProcessesKill}, gov, plainHost)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the process was not killed")
	}
	if got := strings.TrimSpace(readFile(filepath.Join(dir, "cgroup.freeze"))); got != "1" {
		t.Fatalf("not frozen after the kill: %q", got)
	}

	c.apply(map[uint32]string{}, gov, plainHost)
	waitFor(t, func() bool { return cgroupEvent(dir, "frozen") == "0" }, "thawed")

	// killed, and its cgroup removed at once, as a service manager does
	cmd = exec.Command("sleep", "300")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c.apply(map[uint32]string{9: config.ProcessesKill}, gov, plainHost)
	_ = cmd.Wait()
	waitFor(t, func() bool { return os.Remove(dir) == nil }, "removed")
	c.apply(map[uint32]string{9: config.ProcessesKill}, gov, plainHost)
	c.apply(map[uint32]string{9: config.ProcessesKill}, map[uint32][]string{}, plainHost)
	if c.held(9) != heldKilled || len(c.notes()) != 0 {
		t.Fatalf("held %q, notes %v", c.held(9), c.notes())
	}
}

func waitFor(t *testing.T, ok func() bool, what string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not %s", what)
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func cgroupEvent(dir, key string) string {
	for _, line := range strings.Split(readFile(filepath.Join(dir, "cgroup.events")), "\n") {
		if v, ok := strings.CutPrefix(line, key+" "); ok {
			return v
		}
	}
	return ""
}

func procState(pid int) string {
	return readFile(fmt.Sprintf("/proc/%d/stat", pid))
}
