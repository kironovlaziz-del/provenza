// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// The protected places (docs/egress-lockdown.md, "What a governed process
// may not touch"). Whatever its workload's mode, and whatever user it runs
// as, a process the sensor governs may not:
//
//   - change Provenza's own files on this host, nor read its secrets;
//   - change the host's ways to persist or to escalate: cron, systemd units
//     (people's own too), sudoers, PAM, the loader's preload, the boot,
//     kernel modules' config, people's SSH keys;
//   - read the host's and people's secrets: /etc/shadow, ~/.ssh, ~/.aws, and
//     a .env file outside the agent's working directory - unless the file is
//     its own (a process that does not run as root reading a file it owns);
//   - connect to the host's control sockets: Docker, Podman, containerd,
//     systemd's private socket, the sensor's run socket, and - for a process
//     that runs as root - the D-Bus system bus (systemd-run);
//   - mount, move a mount or unmount anything (sensor.bpf.c).
//
// The kernel refuses it (BPF LSM) and the sensor reports it; Provenza
// quarantines the agent. The places are named here by path and handed to
// the kernel by inode: a directory protects everything under it, whatever
// path, symlink or bind mount leads to it; a file is also protected by its
// name in its directory, so replacing it or making it later is covered.
// The set is refreshed every containEvery and when the policy changes.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
	"golang.org/x/sys/unix"
)

const (
	pw  = bpfobj.PWrite
	prw = bpfobj.PRead | bpfobj.PWrite
	pc  = bpfobj.PConnect

	// working directories read per workload, at most
	maxWorkdirs = 64
)

type protectRule struct {
	path  string
	flags uint32
}

// builtinProtect: the places named by absolute path.
var builtinProtect = []protectRule{
	// Provenza on this host: its configuration, keys and state
	{"/etc/provenza-sensor", prw}, {"/var/lib/provenza-sensor", prw}, {"/run/provenza-sensor", prw},
	{"/etc/provenza", prw}, {"/etc/provenza-proxy", prw}, {"/var/lib/provenza-proxy", prw},
	{"/etc/provenza-agent", prw}, {"/var/lib/provenza-agent", prw}, {"/opt/provenza", prw}, {"/run/provenza", prw},
	{"/usr/local/bin/provenza-sensor", pw}, {"/usr/local/bin/provenza-proxy", pw},
	{"/usr/local/bin/provenza-agent", pw}, {"/usr/local/bin/provenza", pw},
	{"/run/provenza-sensor/run.sock", pc}, {"/run/provenza/bot.sock", pc},

	// to persist: scheduled jobs and services
	{"/etc/crontab", pw}, {"/etc/cron.d", pw}, {"/etc/cron.hourly", pw}, {"/etc/cron.daily", pw},
	{"/etc/cron.weekly", pw}, {"/etc/cron.monthly", pw}, {"/etc/anacrontab", pw}, {"/var/spool/cron", pw},
	{"/etc/systemd", pw}, {"/lib/systemd/system", pw}, {"/usr/lib/systemd/system", pw},
	{"/run/systemd/system", pw}, {"/etc/containers/systemd", pw}, {"/etc/init.d", pw}, {"/etc/rc.local", pw},
	{"/etc/profile", pw}, {"/etc/profile.d", pw}, {"/etc/bash.bashrc", pw}, {"/etc/environment", pw},
	{"/etc/apt/apt.conf.d", pw}, {"/etc/udev/rules.d", pw},

	// to escalate: who may do what, what every program loads, the boot
	{"/etc/sudoers", pw}, {"/etc/sudoers.d", pw}, {"/etc/pam.d", pw}, {"/etc/security", pw},
	{"/etc/polkit-1", pw}, {"/etc/dbus-1", pw}, {"/etc/passwd", pw}, {"/etc/group", pw}, {"/etc/hosts", pw},
	{"/etc/shadow", prw}, {"/etc/gshadow", prw}, {"/etc/ssh", pw},
	{"/etc/ld.so.preload", pw}, {"/etc/ld.so.conf", pw}, {"/etc/ld.so.conf.d", pw},
	{"/boot", pw}, {"/etc/default/grub", pw}, {"/etc/default/grub.d", pw},
	{"/etc/modules", pw}, {"/etc/modules-load.d", pw}, {"/etc/modprobe.d", pw},
	{"/etc/sysctl.conf", pw}, {"/etc/sysctl.d", pw}, {"/etc/docker", pw}, {"/etc/containers", pw},

	// the host's control sockets: what they start is outside the agent's cgroup
	{"/run/docker.sock", pc}, {"/run/podman/podman.sock", pc}, {"/run/containerd/containerd.sock", pc},
	{"/run/systemd/private", pc},
	// polkit keeps an ordinary user in check there; root may systemd-run
	{"/run/dbus/system_bus_socket", pc | bpfobj.PRootOnly},
}

// homeProtect: in every person's home (and root's). A person's own systemd
// units run in their user manager, outside the agent's cgroup. (Shells'
// start-up files are not here: installers - nvm, rustup, conda - write them.)
var homeProtect = []protectRule{
	{".ssh", prw}, {".aws", prw}, {".config/systemd", pw}, {".config/autostart", pw},
}

// anywhereProtect: a name protected wherever it is - not under the
// workload's working directory, nor (bpf: for a process not running as root)
// a file of the caller's own.
var anywhereProtect = []protectRule{{".env", bpfobj.PRead | bpfobj.PWorkdir}}

// protectHost: where the host's files are (hostRoot: PID 1's root; "" = /;
// tests use a directory).
type protectHost struct {
	root string
}

func (h protectHost) abs(p string) string { return filepath.Join(h.root, p) }

// homes: root's and the people's home directories, from /etc/passwd.
func (h protectHost) homes() []string {
	f, err := os.Open(h.abs("/etc/passwd"))
	if err != nil {
		return []string{"/root"}
	}
	defer f.Close()
	seen := map[string]bool{"/root": true}
	out := []string{"/root"}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || (uid != 0 && (uid < 1000 || uid == 65534)) {
			continue
		}
		home := filepath.Clean(fields[5])
		if !filepath.IsAbs(home) || home == "/" || strings.HasPrefix(home, "/nonexistent") || seen[home] {
			continue
		}
		seen[home] = true
		out = append(out, home)
	}
	return out
}

// rules: every place to protect on this host.
func (h protectHost) rules() []protectRule {
	out := append([]protectRule(nil), builtinProtect...)
	for _, home := range h.homes() {
		for _, r := range homeProtect {
			out = append(out, protectRule{filepath.Join(home, r.path), r.flags})
		}
	}
	return out
}

// kdev: the kernel's dev_t of a stat result (sb->s_dev), not glibc's st_dev.
func kdev(st *syscall.Stat_t) uint32 {
	d := uint64(st.Dev)
	return unix.Major(d)<<20 | unix.Minor(d)
}

func statKey(p string) (bpfobj.InodeKey, os.FileInfo, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return bpfobj.InodeKey{}, nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return bpfobj.InodeKey{}, nil, errors.New("no stat")
	}
	return bpfobj.InodeKey{Dev: kdev(st), Ino: st.Ino}, fi, nil
}

// fnv1a: the hash the kernel computes over a name (sensor.bpf.c name_hash).
func fnv1a(s string) uint64 {
	h := uint64(0xcbf29ce484222325)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 0x100000001b3
	}
	return h
}

// resolve: the kernel's keys for the rules. A place that does not exist is
// protected by its name in its directory (when that exists). A place that
// could not be looked up for another reason is in missed: it is not
// protected, and the sensor says so (hostpath.go).
func (h protectHost) resolve(rules []protectRule) (map[bpfobj.InodeKey]uint32, map[bpfobj.NameKey]uint32, missedPaths) {
	inodes := map[bpfobj.InodeKey]uint32{}
	names := map[bpfobj.NameKey]uint32{}
	missed := missedPaths{}
	root := openRoot(h.root)
	defer root.close()
	for _, r := range rules {
		k, err := root.stat(r.path)
		if err == nil {
			inodes[k] |= r.flags
		} else if !notThere(err) {
			missed.add(r.path, err)
		}
		if r.flags&^bpfobj.PConnect == 0 {
			continue // a socket is matched by its inode only
		}
		dir, derr := root.stat(filepath.Dir(r.path))
		if derr == nil {
			names[bpfobj.NameKey{Dev: dir.Dev, Dir: dir.Ino, Name: fnv1a(filepath.Base(r.path))}] |= r.flags
		} else if !notThere(derr) {
			missed.add(r.path, derr)
		}
	}
	for _, r := range anywhereProtect {
		names[bpfobj.NameKey{Name: fnv1a(r.path)}] |= r.flags
	}
	return inodes, names, missed
}

// workdirs: the working directories of the governed workloads' processes
// (each process's, as the kernel sees it, containers' too), so a .env there
// is the agent's own. A process whose working directory is its root ("/")
// names none.
func workdirs(procs map[uint32][]int) map[bpfobj.WorkdirKey]uint8 {
	out := map[bpfobj.WorkdirKey]uint8{}
	for wid, pids := range procs {
		n := 0
		for _, pid := range pids {
			if n >= maxWorkdirs {
				break
			}
			base := "/proc/" + strconv.Itoa(pid)
			cwd, _, err := statKey(base + "/cwd")
			if err != nil {
				continue
			}
			if root, _, err := statKey(base + "/root"); err == nil && root == cwd {
				continue
			}
			k := bpfobj.WorkdirKey{Wid: wid, Dev: cwd.Dev, Ino: cwd.Ino}
			if _, ok := out[k]; !ok {
				out[k] = 1
				n++
			}
		}
	}
	return out
}

// governedProcs: the processes of each governed workload, from its cgroups.
func (d *Daemon) governedProcs() map[uint32][]int {
	d.mu.Lock()
	rels := map[uint32][]string{}
	for id, wid := range d.cgWid {
		if rel, ok := d.cgRel[id]; ok && wid < config.ReservedWorkloads {
			rels[wid] = append(rels[wid], rel)
		}
	}
	d.mu.Unlock()
	out := map[uint32][]int{}
	for wid, list := range rels {
		for _, rel := range list {
			out[wid] = append(out[wid], cgroupPids(filepath.Join(d.cfg.CgroupRoot, rel), 4*maxWorkdirs)...)
		}
	}
	return out
}

// cgroupPids: up to max processes in the cgroup (not below it).
func cgroupPids(dir string, max int) []int {
	f, err := os.Open(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []int
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(out) < max {
		if pid, err := strconv.Atoi(strings.TrimSpace(sc.Text())); err == nil {
			out = append(out, pid)
		}
	}
	return out
}

// refreshProtections hands the kernel the protected places and the
// workloads' working directories as they are now.
func (d *Daemon) refreshProtections() {
	if d.kernel == nil || len(d.kernel.Protect) == 0 {
		return // no hook to read them
	}
	dir, hostNote := hostRoot()
	host := protectHost{root: dir}
	inodes, names, missed := host.resolve(host.rules())
	if err := d.kernel.SetProtections(inodes, names); err != nil {
		slog.Error("protected places", "err", err)
	}
	var notes []string
	if hostNote != "" {
		notes = append(notes, hostNote)
	}
	if len(missed) > 0 {
		notes = append(notes, fmt.Sprintf("%d protected place(s) could not be looked up, so they are not protected: %s",
			len(missed), missed.list()))
	}
	d.mu.Lock()
	changed := strings.Join(notes, "\n") != strings.Join(d.protectNotes, "\n")
	d.protectNotes = notes
	d.mu.Unlock()
	if changed {
		for _, n := range notes {
			slog.Warn("protected places", "note", n)
		}
	}
	if err := d.kernel.SetWorkdirs(workdirs(d.governedProcs())); err != nil {
		slog.Warn("working directories", "err", err)
	}
}

// protectLoop refreshes them every containEvery and when nudged, and the
// workloads' own rules every ruleRefresh (rules.go).
func (d *Daemon) protectLoop(ctx context.Context) {
	t := time.NewTicker(ruleRefresh)
	defer t.Stop()
	var last time.Time
	for {
		if time.Since(last) >= containEvery {
			d.refreshProtections()
			last = time.Now()
		}
		d.refreshFileRules()
		d.refreshPlaces()
		select {
		case <-ctx.Done():
			return
		case <-d.protectKick:
			last = time.Time{}
		case <-t.C:
		}
	}
}

func (d *Daemon) nudgeProtect() {
	if d.protectKick == nil {
		return
	}
	select {
	case d.protectKick <- struct{}{}:
	default:
	}
}
