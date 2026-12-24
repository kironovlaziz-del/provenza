// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

// Package kern loads the sensor's kernel program, attaches it, and is the
// only code that writes its maps.
package kern

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
)

// Hooks maps each cgroup program to its attach type.
var hooks = []struct {
	prog   string
	attach ebpf.AttachType
	name   string
}{
	{"pvz_connect4", ebpf.AttachCGroupInet4Connect, "connect4"},
	{"pvz_connect6", ebpf.AttachCGroupInet6Connect, "connect6"},
	{"pvz_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg, "sendmsg4"},
	{"pvz_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg, "sendmsg6"},
	{"pvz_recvmsg4", ebpf.AttachCGroupUDP4Recvmsg, "recvmsg4"},
	{"pvz_recvmsg6", ebpf.AttachCGroupUDP6Recvmsg, "recvmsg6"},
	{"pvz_getpeername4", ebpf.AttachCgroupInet4GetPeername, "getpeername4"},
	{"pvz_getpeername6", ebpf.AttachCgroupInet6GetPeername, "getpeername6"},
	{"pvz_sock_create", ebpf.AttachCGroupInetSockCreate, "sock_create"},
	{"pvz_egress", ebpf.AttachCGroupInetEgress, "egress"},
	{"pvz_ingress", ebpf.AttachCGroupInetIngress, "ingress"},
}

// Options for Load.
type Options struct {
	// Cgroup the programs attach to; they act on it and everything below.
	// The host's cgroup v2 root in production.
	AttachCgroup string
	// Directory in bpffs where the links are pinned, so containment stays in
	// force while the daemon restarts. "" = do not pin (tests).
	PinDir string
	// Ring buffer size in bytes (power of two); 0 = the object's default.
	RingBytes uint32
}

// Kernel is the loaded program and its maps.
type Kernel struct {
	coll  *ebpf.Collection
	links []link.Link

	Cgroups      *ebpf.Map
	UIDs         *ebpf.Map
	Workloads    *ebpf.Map
	Allow4       *ebpf.Map
	Allow6       *ebpf.Map
	Globals      *ebpf.Map
	Literal      *ebpf.Map
	WatchParents *ebpf.Map
	Stats        *ebpf.Map
	Events       *ebpf.Map
	SensorSelf   *ebpf.Map

	// the protected places (protect.go fills them)
	ProtectInodes *ebpf.Map
	ProtectNames  *ebpf.Map
	Workdirs      *ebpf.Map
	// the agent's own rules (rules.go fills them)
	FileRules  *ebpf.Map
	WriteAllow *ebpf.Map
	ExecAllow  *ebpf.Map
	ExecNames  *ebpf.Map
	// the organization's own places (places.go fills them)
	PlaceSets   *ebpf.Map
	PlaceInodes *ebpf.Map
	PlaceNames  *ebpf.Map

	// the optional LSM programs the kernel accepted, and the hooks attached:
	// Tamper - a governed process cannot leave its cgroup or switch the
	// sensor off; Protect - nor touch the protected places (sensor.bpf.c)
	lsmLoaded []string
	Tamper    []string
	Protect   []string

	// What is in force, for the heartbeat.
	Hooks []string
	LSM   bool
	Mkdir bool
	Notes []string // why an optional part is missing
	// LSMState: what became of the BPF LSM program, for the heartbeat
	// (LSMActive, LSMInactive, LSMUnavailable).
	LSMState string

	mu  sync.Mutex // serializes map writes from the daemon's goroutines
	cur *genState
}

// What became of the BPF LSM program (Kernel.LSMState).
const (
	// LSMActive: attached, and the kernel runs it.
	LSMActive = "active"
	// LSMInactive: the kernel accepts the program but was booted without
	// "bpf" among its LSMs; adding it to the lsm= boot parameter turns it on
	// (provenza-sensor prepare-bpf-lsm).
	LSMInactive = "inactive"
	// LSMUnavailable: the kernel refused the program (built without
	// CONFIG_BPF_LSM) or it could not be attached.
	LSMUnavailable = "unavailable"
)

// NoteLSMInactive is the note an inactive BPF LSM leaves in Notes.
const NoteLSMInactive = "BPF LSM: loaded, but not active in this kernel (add bpf to the lsm= boot parameter)"

// Load loads everything the kernel accepts, without attaching anything. The
// core programs are required; LSM and the cgroup tracepoints are optional.
//
// The caller fills the maps, then calls Attach: on a restart, pinned hooks
// switch to the new programs (and their maps) at that moment, so the maps
// must already hold the whole policy.
func Load(opt Options) (*Kernel, error) {
	spec, err := bpfobj.Spec()
	if err != nil {
		return nil, err
	}
	if opt.RingBytes != 0 {
		spec.Maps["events"].MaxEntries = opt.RingBytes
	}
	optional := map[string]bool{}
	for _, p := range append(append(append(append([]string{}, bpfobj.LSMProgs...), bpfobj.MkdirProgs...),
		bpfobj.TamperProgs...), bpfobj.ProtectProgs...) {
		optional[p] = true
	}

	// Maps first, shared by every program.
	core := spec.Copy()
	for name := range core.Programs {
		if optional[name] {
			delete(core.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(core)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("the kernel refused the sensor's program: %+v", ve)
		}
		return nil, fmt.Errorf("loading the sensor's program: %w", err)
	}
	k := &Kernel{coll: coll}
	k.Cgroups = coll.Maps["cgroups"]
	k.UIDs = coll.Maps["uids"]
	k.Workloads = coll.Maps["workloads"]
	k.Allow4 = coll.Maps["allow4"]
	k.Allow6 = coll.Maps["allow6"]
	k.Globals = coll.Maps["globals"]
	k.Literal = coll.Maps["literal_paths"]
	k.WatchParents = coll.Maps["watch_parents"]
	k.Stats = coll.Maps["stats"]
	k.Events = coll.Maps["events"]
	k.SensorSelf = coll.Maps["sensor_self"]
	k.ProtectInodes = coll.Maps["protect_inodes"]
	k.ProtectNames = coll.Maps["protect_names"]
	k.Workdirs = coll.Maps["workdirs"]
	k.FileRules = coll.Maps["file_rules"]
	k.WriteAllow = coll.Maps["write_allow"]
	k.ExecAllow = coll.Maps["exec_allow"]
	k.ExecNames = coll.Maps["exec_names"]
	k.PlaceSets = coll.Maps["place_sets"]
	k.PlaceInodes = coll.Maps["place_inodes"]
	k.PlaceNames = coll.Maps["place_names"]
	// the tamper hooks never hold the sensor's own process
	if err := k.SensorSelf.Update(uint32(0), bpfobj.SelfCfg{TGID: uint32(os.Getpid())}, ebpf.UpdateAny); err != nil {
		coll.Close()
		return nil, fmt.Errorf("sensor_self: %w", err)
	}

	// Optional programs reuse the same maps.
	k.LSM = k.loadOptional(spec, bpfobj.LSMProgs, "BPF LSM (socket families other than IP)")
	if !k.LSM {
		k.LSMState = LSMUnavailable
	}
	k.Mkdir = k.loadOptional(spec, bpfobj.MkdirProgs, "cgroup tracepoints (new cgroups governed at creation)")
	if k.LSM {
		for _, p := range bpfobj.TamperProgs {
			if k.loadOptional(spec, []string{p}, "BPF LSM "+lsmHooks[p]+" (a governed process cannot leave its cgroup or switch the sensor off)") {
				k.lsmLoaded = append(k.lsmLoaded, p)
			}
		}
		for _, p := range bpfobj.ProtectProgs {
			if k.loadOptional(spec, []string{p}, "BPF LSM "+lsmHooks[p]+" (the protected places)") {
				k.lsmLoaded = append(k.lsmLoaded, p)
			}
		}
	}
	return k, nil
}

func (k *Kernel) loadOptional(spec *ebpf.CollectionSpec, progs []string, what string) bool {
	s := spec.Copy()
	for name := range s.Programs {
		if !contains(progs, name) {
			delete(s.Programs, name)
		}
	}
	replace := map[string]*ebpf.Map{}
	for name := range s.Maps {
		if m := k.coll.Maps[name]; m != nil {
			replace[name] = m
		}
	}
	c, err := ebpf.NewCollectionWithOptions(s, ebpf.CollectionOptions{MapReplacements: replace})
	if err != nil {
		k.Notes = append(k.Notes, fmt.Sprintf("%s: not available on this kernel (%v)", what, err))
		return false
	}
	for name, p := range c.Programs {
		k.coll.Programs[name] = p
	}
	return true
}

// lsmHooks: the LSM hook of each optional LSM program; its pin is
// "tamper_<hook>" or "protect_<hook>".
var lsmHooks = map[string]string{
	"pvz_inode_perm":  "inode_permission",
	"pvz_bpf":         "bpf",
	"pvz_task_kill":   "task_kill",
	"pvz_ptrace":      "ptrace_access_check",
	"pvz_kernel_read": "kernel_read_file",
	"pvz_kernel_load": "kernel_load_data",

	"pvz_file_open":     "file_open",
	"pvz_inode_create":  "inode_create",
	"pvz_inode_mkdir":   "inode_mkdir",
	"pvz_inode_mknod":   "inode_mknod",
	"pvz_inode_symlink": "inode_symlink",
	"pvz_inode_unlink":  "inode_unlink",
	"pvz_inode_rmdir":   "inode_rmdir",
	"pvz_inode_rename":  "inode_rename",
	"pvz_inode_link":    "inode_link",
	"pvz_path_truncate": "path_truncate",
	"pvz_path_chmod":    "path_chmod",
	"pvz_path_chown":    "path_chown",
	"pvz_unix_connect":  "unix_stream_connect",
	"pvz_unix_send":     "unix_may_send",
	"pvz_sb_mount":      "sb_mount",
	"pvz_move_mount":    "move_mount",
	"pvz_sb_umount":     "sb_umount",
}

// NoteTamperMissing / NoteProtectMissing: some of those hooks are not in
// force (the note names them).
const (
	NoteTamperMissing  = "BPF LSM: not every tamper hook is in force"
	NoteProtectMissing = "BPF LSM: not every hook of the protected places is in force"
)

// HookPlaces: listed among the hooks by a sensor that holds agents to the
// organization's own places (policy "places"); an older one does not know them.
const HookPlaces = "protected_paths"

// attachLSM attaches the loaded programs of a group; the hooks attached.
func (k *Kernel) attachLSM(opt Options, progs []string, pin, note string) []string {
	var attached, missing []string
	for _, p := range progs {
		hook := lsmHooks[p]
		if !contains(k.lsmLoaded, p) {
			missing = append(missing, hook)
			continue
		}
		prog := k.coll.Programs[p]
		l, err := k.pinnedOr(opt, pin+"_"+hook, func() (link.Link, error) {
			return link.AttachLSM(link.LSMOptions{Program: prog})
		})
		if err != nil {
			missing = append(missing, hook)
			k.Notes = append(k.Notes, fmt.Sprintf("BPF LSM %s: not attached (%v)", hook, err))
			continue
		}
		k.links = append(k.links, l)
		k.Hooks = append(k.Hooks, "lsm_"+hook)
		attached = append(attached, hook)
	}
	if len(missing) > 0 {
		k.Notes = append(k.Notes, note+": "+strings.Join(missing, ", "))
	}
	return attached
}

// Attach puts the programs on their hooks (see Load).
func (k *Kernel) Attach(opt Options) error {
	for _, h := range hooks {
		prog := k.coll.Programs[h.prog]
		l, err := k.attachCgroup(opt, h.name, prog, h.attach)
		if err != nil {
			return fmt.Errorf("attaching %s to %s: %w", h.name, opt.AttachCgroup, err)
		}
		k.links = append(k.links, l)
		k.Hooks = append(k.Hooks, h.name)
	}
	// A BPF LSM program loads and attaches even when the kernel was booted
	// without "bpf" in its active LSMs - and then never runs. Report it as
	// missing rather than claim a protection that is not there.
	if k.LSM {
		if active, err := bpfLSMActive(); err == nil && !active {
			k.LSM = false
			k.LSMState = LSMInactive
			k.Notes = append(k.Notes, NoteLSMInactive)
		}
	}
	if k.LSM {
		l, err := k.pinnedOr(opt, "socket_family", func() (link.Link, error) {
			return link.AttachLSM(link.LSMOptions{Program: k.coll.Programs["pvz_socket_family"]})
		})
		if err != nil {
			k.LSM = false
			k.LSMState = LSMUnavailable
			k.Notes = append(k.Notes, fmt.Sprintf("BPF LSM: not attached (%v)", err))
		} else {
			k.LSMState = LSMActive
			k.links = append(k.links, l)
			k.Hooks = append(k.Hooks, "lsm_socket_create")
		}
	}
	if k.LSM {
		k.Tamper = k.attachLSM(opt, bpfobj.TamperProgs, "tamper", NoteTamperMissing)
		k.Protect = k.attachLSM(opt, bpfobj.ProtectProgs, "protect", NoteProtectMissing)
		if len(k.Protect) == len(bpfobj.ProtectProgs) {
			k.Hooks = append(k.Hooks, HookPlaces)
		}
	}
	if k.Mkdir {
		for _, tp := range []struct{ prog, name string }{
			{"pvz_cgroup_mkdir", "cgroup_mkdir"}, {"pvz_cgroup_rmdir", "cgroup_rmdir"},
		} {
			prog := k.coll.Programs[tp.prog]
			l, err := k.pinnedOr(opt, tp.name, func() (link.Link, error) {
				return link.AttachRawTracepoint(link.RawTracepointOptions{Name: tp.name, Program: prog})
			})
			if err != nil {
				k.Mkdir = false
				k.Notes = append(k.Notes, fmt.Sprintf("cgroup tracepoint %s: not attached (%v)", tp.name, err))
				break
			}
			k.links = append(k.links, l)
			k.Hooks = append(k.Hooks, tp.name)
		}
	}
	return nil
}

// attachCgroup attaches one cgroup program. With a pin directory, a link
// pinned by an earlier run is updated to the new program in place: the hook
// is never empty across a restart or an upgrade.
func (k *Kernel) attachCgroup(opt Options, name string, prog *ebpf.Program, at ebpf.AttachType) (link.Link, error) {
	return k.pinnedOr(opt, name, func() (link.Link, error) {
		return link.AttachCgroup(link.CgroupOptions{Path: opt.AttachCgroup, Attach: at, Program: prog})
	})
}

func (k *Kernel) pinnedOr(opt Options, name string, attach func() (link.Link, error)) (link.Link, error) {
	if opt.PinDir == "" {
		return attach()
	}
	path := filepath.Join(opt.PinDir, name)
	if old, err := link.LoadPinnedLink(path, nil); err == nil {
		prog := k.programFor(name)
		if prog != nil {
			if err := old.Update(prog); err == nil {
				return old, nil
			}
		}
		// Cannot be updated (a different attach type or kernel): replace it
		// only after the new one is in place.
		l, err := attach()
		if err != nil {
			old.Close()
			return nil, err
		}
		_ = old.Unpin()
		old.Close()
		if err := l.Pin(path); err != nil {
			l.Close()
			return nil, err
		}
		return l, nil
	}
	if err := os.MkdirAll(opt.PinDir, 0o700); err != nil {
		return nil, err
	}
	l, err := attach()
	if err != nil {
		return nil, err
	}
	if err := l.Pin(path); err != nil {
		l.Close()
		return nil, fmt.Errorf("pinning %s: %w", name, err)
	}
	return l, nil
}

func (k *Kernel) programFor(hook string) *ebpf.Program {
	for _, h := range hooks {
		if h.name == hook {
			return k.coll.Programs[h.prog]
		}
	}
	switch hook {
	case "socket_family":
		return k.coll.Programs["pvz_socket_family"]
	case "cgroup_mkdir":
		return k.coll.Programs["pvz_cgroup_mkdir"]
	case "cgroup_rmdir":
		return k.coll.Programs["pvz_cgroup_rmdir"]
	}
	for _, group := range []struct {
		pin   string
		progs []string
	}{{"tamper", bpfobj.TamperProgs}, {"protect", bpfobj.ProtectProgs}} {
		for _, p := range group.progs {
			if hook == group.pin+"_"+lsmHooks[p] {
				return k.coll.Programs[p]
			}
		}
	}
	return nil
}

// Close releases this process's handles. Pinned links stay attached: the
// workloads stay contained until Detach.
func (k *Kernel) Close() {
	for _, l := range k.links {
		l.Close()
	}
	if k.coll != nil {
		k.coll.Close()
	}
}

// Detach removes the sensor from the kernel (provenza-sensor uninstall).
func Detach(pinDir string) error {
	entries, err := os.ReadDir(pinDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		path := filepath.Join(pinDir, e.Name())
		l, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		if err := l.Unpin(); err != nil {
			errs = append(errs, err)
		}
		l.Close()
	}
	if len(errs) == 0 {
		_ = os.Remove(pinDir)
	}
	return errors.Join(errs...)
}

// Reader opens the event ring buffer.
func (k *Kernel) Reader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(k.Events)
}

// Stat reads one of the per-CPU counters, summed.
func (k *Kernel) Stat(idx uint32) uint64 {
	var per []uint64
	if err := k.Stats.Lookup(idx, &per); err != nil {
		return 0
	}
	var sum uint64
	for _, v := range per {
		sum += v
	}
	return sum
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// bpfLSMActive reports whether "bpf" is among the kernel's active LSMs.
func bpfLSMActive() (bool, error) {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false, err
	}
	for _, name := range strings.Split(strings.TrimSpace(string(b)), ",") {
		if name == "bpf" {
			return true, nil
		}
	}
	return false, nil
}
