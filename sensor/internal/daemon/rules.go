// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// The agent's own file and program rules (docs/egress-lockdown.md, "The
// agent's files and programs"). Per workload, like its network: observe
// first - what it changes outside the directories it may change, and the
// programs it runs outside its list, are reported, nothing is refused -
// then enforce, where the kernel refuses them (sensor.bpf.c, "the agent's
// rules").
//
// The rules name paths as the agent sees them. The kernel needs inodes, so
// each path is looked up from the host and from inside every mount
// namespace the workload's processes run in (/proc/<pid>/root: a
// container's own files), every ruleRefresh while a workload has rules -
// soon after a container starts, its own directories are in.
//
// What the kernel reports is a path within one file system (names up to its
// root, and its device); the sensor turns it into the path the agent sees
// from that process's mount table, and, for a write it only observed, into
// a directory worth allowing: the agent's working directory for anything
// under it, /tmp and the like as a whole, else at most observedDepth
// levels. The same report goes at most once per observedGap.

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
	"github.com/kironovlaziz-del/provenza/sensor/internal/kern"
)

const (
	// how often the rules' inodes are looked up again
	ruleRefresh = 5 * time.Second
	// an observed directory is at most this deep (outside the working directory)
	observedDepth = 4
	// the same observed write or program is reported at most this often
	observedGap = time.Minute
	// mount tables are read again after this long
	mountsFresh = 10 * time.Second
)

// volatile directories reported as a whole
var volatileDirs = []string{"/tmp", "/var/tmp", "/dev/shm"}

func rulesValue(mode string) uint8 {
	switch mode {
	case config.RulesObserve:
		return bpfobj.RulesObserve
	case config.RulesEnforce:
		return bpfobj.RulesEnforce
	}
	return bpfobj.RulesOff
}

// ruleRoots: where to look a workload's paths up - the host, and one
// process of each other mount namespace it runs in.
func ruleRoots(host string, pids []int) []string {
	roots := []string{host}
	seen := map[bpfobj.InodeKey]bool{}
	own := "/proc/self/ns/mnt" // host is the sensor's own view
	if host != "/" {
		own = "/proc/1/ns/mnt"
	}
	if k, _, err := statKey(own); err == nil {
		seen[k] = true // the same files as host
	}
	for _, pid := range pids {
		base := "/proc/" + strconv.Itoa(pid)
		k, _, err := statKey(base + "/ns/mnt")
		if err != nil || seen[k] {
			continue
		}
		seen[k] = true
		roots = append(roots, base+"/root")
	}
	return roots
}

// fileRules: what the kernel holds for the workloads' own rules, and the
// allowed paths found in none of the workload's roots (by workload): they
// allow nothing, and the sensor says so.
func fileRules(p *config.Policy, procs map[uint32][]int) (kern.FileRules, map[uint32]missedPaths) {
	r := kern.FileRules{
		Cfg:   map[uint32]bpfobj.FileCfg{},
		Write: map[bpfobj.WorkdirKey]uint8{},
		Exec:  map[bpfobj.WorkdirKey]uint8{},
		Names: map[bpfobj.ExecNameKey]uint8{},
	}
	missed := map[uint32]missedPaths{}
	if p == nil {
		return r, missed
	}
	host, _ := hostRoot()
	for _, w := range p.Workloads {
		cfg := bpfobj.FileCfg{Files: rulesValue(w.FilesMode), Exec: rulesValue(w.ExecMode)}
		if w.ID >= config.ReservedWorkloads || (cfg.Files == bpfobj.RulesOff && cfg.Exec == bpfobj.RulesOff) {
			continue
		}
		r.Cfg[w.ID] = cfg
		var roots []*lookupRoot
		for _, dir := range ruleRoots(host, procs[w.ID]) {
			roots = append(roots, openRoot(dir))
		}
		m := missedPaths{}
		if cfg.Files != bpfobj.RulesOff {
			for _, dir := range w.WriteAllow {
				var first error
				found := false
				for _, root := range roots {
					k, err := root.stat(dir)
					if err == nil {
						r.Write[bpfobj.WorkdirKey{Wid: w.ID, Dev: k.Dev, Ino: k.Ino}] = 1
						found = true
					} else if first == nil {
						first = err
					}
				}
				if !found {
					m.add(dir, first)
				}
			}
		}
		if cfg.Exec != bpfobj.RulesOff {
			for _, prog := range w.ExecAllow {
				var first error
				found := false
				for _, root := range roots {
					if k, err := root.stat(prog); err == nil {
						r.Exec[bpfobj.WorkdirKey{Wid: w.ID, Dev: k.Dev, Ino: k.Ino}] = 1
					}
					// a program not there yet is kept by its name in its directory
					d, err := root.stat(filepath.Dir(prog))
					if err == nil {
						r.Names[bpfobj.ExecNameKey{Wid: w.ID, Dev: d.Dev, Dir: d.Ino, Name: fnv1a(filepath.Base(prog))}] = 1
						found = true
					} else if first == nil {
						first = err
					}
				}
				if !found {
					m.add(prog, first)
				}
			}
		}
		for _, root := range roots {
			root.close()
		}
		if len(m) > 0 {
			missed[w.ID] = m
		}
	}
	return r, missed
}

func (d *Daemon) refreshFileRules() {
	if d.kernel == nil || len(d.kernel.Protect) == 0 {
		return
	}
	d.mu.Lock()
	p := d.policy
	d.mu.Unlock()
	rules, missed := fileRules(p, d.governedProcs())
	if err := d.kernel.SetFileRules(rules); err != nil {
		slog.Error("file and program rules", "err", err)
	}
	notes := fileRuleNotes(missed)
	d.mu.Lock()
	changed := strings.Join(notes, "\n") != strings.Join(d.fileRuleNotes, "\n")
	d.fileRuleNotes = notes
	d.mu.Unlock()
	if changed {
		for _, n := range notes {
			slog.Warn("file and program rules", "note", n)
		}
	}
}

// fileRuleNotes: one warning per workload with allowed paths not applied.
func fileRuleNotes(missed map[uint32]missedPaths) []string {
	ids := make([]int, 0, len(missed))
	for id := range missed {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	var out []string
	for _, id := range ids {
		m := missed[uint32(id)]
		out = append(out, fmt.Sprintf("workload %d: %d allowed path(s) could not be looked up, so they allow nothing "+
			"(under enforce the agent is refused there): %s", id, len(m), m.list()))
	}
	return out
}

// ---------------------------------------------------------------- paths

type mountEntry struct {
	dev   uint32 // the kernel's dev_t
	root  string // the directory of the file system mounted
	point string // where
}

// mountTables: each process's mount table, read again after mountsFresh.
type mountTables struct {
	mu   sync.Mutex
	byNS map[bpfobj.InodeKey]cachedMounts
	now  func() time.Time
}

type cachedMounts struct {
	at      time.Time
	entries []mountEntry
}

func (m *mountTables) of(pid uint32) []mountEntry {
	base := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	ns, _, err := statKey(base + "/ns/mnt")
	if err != nil {
		base, ns = "/proc/self", bpfobj.InodeKey{} // gone: the sensor's (the host's)
	}
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	m.mu.Lock()
	if m.byNS == nil {
		m.byNS = map[bpfobj.InodeKey]cachedMounts{}
	}
	if c, ok := m.byNS[ns]; ok && now.Sub(c.at) < mountsFresh {
		m.mu.Unlock()
		return c.entries
	}
	m.mu.Unlock()
	entries := readMountinfo(base + "/mountinfo")
	m.mu.Lock()
	if len(m.byNS) > 256 {
		m.byNS = map[bpfobj.InodeKey]cachedMounts{}
	}
	m.byNS[ns] = cachedMounts{at: now, entries: entries}
	m.mu.Unlock()
	return entries
}

func readMountinfo(path string) []mountEntry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []mountEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mm := strings.SplitN(fields[2], ":", 2)
		if len(mm) != 2 {
			continue
		}
		major, err1 := strconv.ParseUint(mm[0], 10, 32)
		minor, err2 := strconv.ParseUint(mm[1], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, mountEntry{
			dev: uint32(major<<20 | minor), root: unescapeMount(fields[3]), point: unescapeMount(fields[4]),
		})
	}
	return out
}

// unescapeMount: mountinfo writes space, tab, newline and backslash as \ooo.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// fsPath: the path within its file system from the names the kernel sent
// (the file's first); exact when they reach the root and none was cut.
func fsPath(e bpfobj.FileEvent) (string, bool) {
	n := int(e.Depth)
	if n > bpfobj.FileNames {
		n = bpfobj.FileNames
	}
	parts := make([]string, 0, n)
	for i := n - 1; i >= 0; i-- {
		name := e.Names[i][:]
		for j, c := range name {
			if c == 0 {
				name = name[:j]
				break
			}
		}
		parts = append(parts, string(name))
	}
	p := "/" + strings.Join(parts, "/")
	exact := e.Flags&bpfobj.FileComplete != 0 && e.Flags&bpfobj.FileCut == 0
	return p, exact
}

// agentPath: the path the agent sees, from its mount table: the mount of
// that file system whose root holds the path (the deepest such root).
func agentPath(fs string, dev uint32, mounts []mountEntry) (string, bool) {
	best := -1
	for i, m := range mounts {
		if m.dev != dev {
			continue
		}
		if m.root != "/" && fs != m.root && !strings.HasPrefix(fs, m.root+"/") {
			continue
		}
		if best < 0 || len(m.root) > len(mounts[best].root) ||
			(len(m.root) == len(mounts[best].root) && len(m.point) < len(mounts[best].point)) {
			best = i
		}
	}
	if best < 0 {
		return "", false
	}
	m := mounts[best]
	rest := fs
	if m.root != "/" {
		rest = strings.TrimPrefix(fs, m.root)
	}
	return filepath.Clean(m.point + "/" + rest), true
}

// observedDir: an observed write's directory as it is worth allowing.
func observedDir(dir, workdir string) string {
	if workdir != "" && workdir != "/" && (dir == workdir || strings.HasPrefix(dir, workdir+"/")) {
		return workdir
	}
	for _, v := range volatileDirs {
		if dir == v || strings.HasPrefix(dir, v+"/") {
			return v
		}
	}
	if strings.HasPrefix(dir, "/run/user/") {
		parts := strings.SplitN(dir, "/", 5) // "", run, user, <uid>, rest
		if len(parts) >= 4 {
			return "/run/user/" + parts[3]
		}
	}
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	if len(parts) > observedDepth {
		parts = parts[:observedDepth]
	}
	return "/" + strings.Join(parts, "/")
}

// seenReports: what went out lately (observedGap), with what was held back.
type seenReports struct {
	mu   sync.Mutex
	last map[string]seenReport
}

type seenReport struct {
	at   time.Time
	held int
}

// take: whether to send this report now, and how many it stands for.
func (s *seenReports) take(key string, now time.Time) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]seenReport{}
	}
	r, ok := s.last[key]
	if ok && now.Sub(r.at) < observedGap {
		r.held++
		s.last[key] = r
		return false, 0
	}
	if len(s.last) > 50000 {
		s.last = map[string]seenReport{}
	}
	s.last[key] = seenReport{at: now}
	return true, r.held + 1
}

// fileReport: the violation for a file event, or false when it is held back.
func (d *Daemon) fileReport(e bpfobj.FileEvent, now time.Time) (client.Violation, bool) {
	v := client.Violation{WorkloadID: e.Wid, Action: actionName(e.Action), Kind: kindName(e.Kind), Count: 1}
	if comm := strings.TrimRight(string(e.Comm[:]), "\x00"); comm != "" {
		v.Comm = &comm
	}
	fs, exact := fsPath(e)
	p := ""
	if e.Depth > 0 || e.Flags&bpfobj.FileComplete != 0 {
		if exact {
			if ap, ok := agentPath(fs, e.Dev, d.mounts.of(e.Pid)); ok {
				p = ap
			} else {
				exact = false
			}
		}
		if !exact {
			p = "…" + fs
		}
	}
	if e.Kind == bpfobj.KindWrite && e.Action == bpfobj.ActObserved && exact {
		p = observedDir(p, d.cwdOf(e.Pid))
	}
	if e.Kind == bpfobj.KindPlace && e.Action == bpfobj.ActObserved {
		if named, ok := d.watchedPath(e); ok {
			p = named
		}
	}
	if e.Kind == bpfobj.KindWrite || e.Kind == bpfobj.KindExec || e.Kind == bpfobj.KindPlace {
		key := strconv.FormatUint(uint64(e.Wid), 10) + "|" + v.Kind + "|" + v.Action + "|" + p
		send, n := d.reports.take(key, now)
		if !send {
			return v, false
		}
		v.Count = uint64(n)
	}
	if len(p) > 255 {
		p = p[:255]
	}
	if p != "" {
		v.DstName = &p
	}
	return v, true
}

// cwdOf: the process's working directory as it sees it ("" when unknown).
func (d *Daemon) cwdOf(pid uint32) string {
	cwd, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cwd")
	if err != nil || !filepath.IsAbs(cwd) {
		return ""
	}
	return cwd
}
