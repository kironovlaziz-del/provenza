// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

// Package bpfobj holds the compiled kernel program (bpf/sensor.bpf.c, built
// by `make bpf`) and the Go mirrors of its map keys, values and events. The
// layouts here must match the C structs byte for byte; bpfobj_test.go checks
// the sizes against the object's BTF.
package bpfobj

import (
	"bytes"
	_ "embed"
	"fmt"

	"github.com/cilium/ebpf"
)

//go:embed sensor.bpf.o
var object []byte

// Program names in the object, by what they need from the kernel.
var (
	// Required: without them there is no containment.
	CoreProgs = []string{
		"pvz_connect4", "pvz_connect6", "pvz_sendmsg4", "pvz_sendmsg6",
		"pvz_recvmsg4", "pvz_recvmsg6", "pvz_getpeername4", "pvz_getpeername6",
		"pvz_sock_create", "pvz_egress", "pvz_ingress",
	}
	// Optional: BPF LSM (socket families) and BTF (new cgroups governed at
	// creation). Their absence is reported, not fatal.
	LSMProgs   = []string{"pvz_socket_family"}
	MkdirProgs = []string{"pvz_cgroup_mkdir", "pvz_cgroup_rmdir"}
	// Optional, BPF LSM too: a governed process cannot leave its cgroup or
	// switch the sensor off. Each loads on its own, so a kernel that refuses
	// one keeps the others.
	TamperProgs = []string{
		"pvz_inode_perm", "pvz_bpf", "pvz_task_kill", "pvz_ptrace", "pvz_kernel_read", "pvz_kernel_load",
	}
	// Optional, BPF LSM: the protected places a governed process may not
	// change, read or connect to, and no mounts. Each loads on its own.
	ProtectProgs = []string{
		"pvz_file_open", "pvz_inode_create", "pvz_inode_mkdir", "pvz_inode_mknod", "pvz_inode_symlink",
		"pvz_inode_unlink", "pvz_inode_rmdir", "pvz_inode_rename", "pvz_inode_link", "pvz_path_truncate",
		"pvz_path_chmod", "pvz_path_chown", "pvz_unix_connect", "pvz_unix_send", "pvz_sb_mount",
		"pvz_move_mount", "pvz_sb_umount",
	}
)

const (
	ModeObserve = 0
	ModeAlert   = 1
	ModeEnforce = 2

	DNSOff    = 0
	DNSListed = 1
	DNSAny    = 2

	CgGoverned = 1
	CgExempt   = 2
	CgPending  = 3

	ActObserved = 1
	ActAlerted  = 2
	ActBlocked  = 3
	ActAllowed  = 4

	KindConnect = 1
	KindSend    = 2
	KindSocket  = 3
	KindPacket  = 4
	KindIngress = 5
	KindDNS     = 6 // from the DNS proxy, not the kernel
	KindFamily  = 7
	// the tamper hooks: a governed process tried to leave its cgroup or to
	// switch the sensor off
	KindCgroupWrite = 8
	KindBPF         = 9
	KindSignal      = 10
	KindTrace       = 11
	KindKernelLoad  = 12
	KindBPFFSWrite  = 13
	// the protect hooks
	KindFileWrite   = 14
	KindSecretRead  = 15
	KindControlSock = 16
	KindMount       = 17
	// the agent's own rules
	KindWrite = 18
	KindExec  = 19
	// the organization's own places
	KindPlace = 20
	KindTrap  = 21

	// FileCfg.Files / .Exec
	RulesOff     = 0
	RulesObserve = 1
	RulesEnforce = 2

	// what a protected inode or name forbids (protect_inodes, protect_names)
	PWrite    = 1
	PRead     = 2
	PConnect  = 4
	PRootOnly = 8
	PWorkdir  = 16
	PPlace    = 32
	PTrap     = 64
	PWatch    = 128

	EvViolation = 1
	EvMkdir     = 2
	EvRmdir     = 3
	EvAllowed   = 4
	EvFile      = 5

	FileNames   = 16
	FileNameLen = 64

	// FileEvent.Flags
	FileComplete = 1 // the names reach the root of the file system
	FileCut      = 2 // a name was cut

	DirEgress  = 0
	DirIngress = 1

	WlDNSv6 = 0x1

	StatEventsLost = 0
	StatMkdirLost  = 1
	StatAllowed    = 2
	StatDenied     = 3
	StatObserved   = 4

	PathLen = 512
)

type CgEntry struct {
	Wid   uint32
	Kind  uint32
	Since uint64
}

type WlKey struct {
	Gen uint32
	Wid uint32
}

type WlCfg struct {
	Mode     uint8
	Isolated uint8
	DNS      uint8
	Flags    uint8
	DNSPort  uint16
	Pad      uint16
}

type LPM4 struct {
	Prefixlen uint32
	Gen       uint32
	Wid       uint32
	Dir       uint8
	Proto     uint8
	Port      uint16
	Addr      [4]byte
}

type LPM6 struct {
	Prefixlen uint32
	Gen       uint32
	Wid       uint32
	Dir       uint8
	Proto     uint8
	Port      uint16
	Addr      [16]byte
}

// FixedBits is the exact-match part of an LPM key: gen, wid, dir, proto, port.
const FixedBits = 96

type Globals struct {
	Gen   uint32
	Epoch uint32
}

// InodeKey: a protected inode (a directory: everything under it). Dev is
// the kernel's dev_t (major << 20 | minor), not stat's st_dev.
type InodeKey struct {
	Dev uint32
	Pad uint32
	Ino uint64
}

// NameKey: a protected name in a directory; Dev 0, Dir 0: the name anywhere.
type NameKey struct {
	Dev  uint32
	Pad  uint32
	Dir  uint64
	Name uint64 // FNV-1a 64
}

// WorkdirKey: a workload's working directory.
type WorkdirKey struct {
	Wid uint32
	Dev uint32
	Ino uint64
}

// FileEvent: a protected place refused, or a write or a program outside
// the agent's rules. Names: from the file up to the root of its file
// system (Dev, the kernel's dev_t).
type FileEvent struct {
	Type   uint8
	Action uint8
	Kind   uint8
	Depth  uint8
	Wid    uint32
	Pid    uint32
	UID    uint32
	Dev    uint32
	Flags  uint8
	Pad    [3]uint8
	Cgid   uint64
	TsNs   uint64
	Ino    uint64 // 0: not there yet
	Comm   [16]byte
	Names  [FileNames][FileNameLen]byte
}

// FileCfg: a workload's own file and program rules (RulesOff/Observe/Enforce).
type FileCfg struct {
	Files uint8
	Exec  uint8
	Pad   [2]uint8
}

// ExecNameKey: a program a workload may run, by its name in its directory.
type ExecNameKey struct {
	Wid  uint32
	Dev  uint32
	Dir  uint64
	Name uint64
}

// SelfCfg: the sensor's own process, which the tamper hooks never hold.
type SelfCfg struct {
	TGID uint32
	Pad  uint32
}

type Event struct {
	Type     uint8
	Action   uint8
	Kind     uint8
	Proto    uint8
	Family   uint8
	Isolated uint8
	Port     uint16
	Wid      uint32
	Pid      uint32
	UID      uint32
	Count    uint32
	Cgid     uint64
	Addr     [16]byte
	Comm     [16]byte
	TsNs     uint64
}

type MkdirEvent struct {
	Type uint8
	Pad  [7]uint8
	Cgid uint64
	Path [PathLen]byte
}

// Spec parses the embedded object.
func Spec() (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("the embedded eBPF object: %w", err)
	}
	return spec, nil
}
