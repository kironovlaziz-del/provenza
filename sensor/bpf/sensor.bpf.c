// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Laziz Kironov
// Part of Provenza - https://github.com/kironovlaziz-del/provenza
//
// Provenza egress sensor: the kernel half.
//
// Governed workloads are cgroups (and everything below them) and user ids
// the sensor's daemon names in `cgroups` / `uids`. Their network is held to
// the workload's policy here, where a process cannot go around it:
//
//   cgroup/connect4|6, sendmsg4|6   every TCP connect and UDP destination;
//                                   DNS (port 53, any server) is rewritten to
//                                   the daemon's DNS proxy for the workload
//   cgroup/recvmsg4|6, getpeername4|6  the rewrite stays invisible to libc
//   cgroup/sock_create              only TCP and UDP sockets (no raw, ICMP,
//                                   SCTP, MPTCP)
//   cgroup_skb/egress|ingress       every packet: the backstop for anything
//                                   that does not pass through connect()
//                                   (TCP Fast Open, connections made before
//                                   a policy change or an isolation) and the
//                                   inbound side (a workload listening for an
//                                   outsider to pull data out)
//   lsm/socket_create               (when BPF LSM is active) no socket
//                                   families but unix, IP and netlink
//   lsm/inode_permission, bpf,      (when BPF LSM is active) a governed process
//   task_kill, ptrace_access_check, cannot leave its cgroup or switch the sensor
//   kernel_read_file,               off: no writes to cgroupfs or bpffs (moving
//   kernel_load_data                itself or a child elsewhere, clone3 into
//                                   another cgroup, removing the pinned hooks),
//                                   no bpf(), no signals or ptrace aimed at the
//                                   sensor, no kernel modules or kexec images
//   lsm/file_open, inode_create,    (when BPF LSM is active) the protected
//   mkdir, mknod, symlink, unlink,  places a governed process may not change
//   rmdir, rename, link,            (Provenza's own files, the host's ways to
//   path_truncate, chmod, chown,    persist or escalate), read (secrets) or
//   unix_stream_connect,            connect to (the host's control sockets):
//   unix_may_send                   the daemon names them by inode
//   lsm/sb_mount, move_mount,       nor mount over them, move or unmount
//   sb_umount                       anything
//   raw_tracepoint/cgroup_mkdir     a new cgroup whose path a workload names
//                                   literally is governed before anything in
//                                   it runs; the daemon is told of all of them
//
// Policy lives in generations: the daemon writes generation N+1 completely,
// then flips `globals.gen` in one write, so a policy change never passes
// through an empty (open) state.
//
// Nothing here decides for processes that are not governed: they return
// "allow" after one or a few map lookups.

#include "uapi.h"
#include "bpf_helpers.h"
#include "bpf_endian.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MAX_LEVEL 16
#define PATH_LEN 512
#define PENDING_NS (2ULL * 1000000000ULL)
#define EVENT_GAP_NS (1000000000ULL)
#define FNV_OFFSET 0xcbf29ce484222325ULL
#define FNV_PRIME 0x100000001b3ULL

enum { MODE_OBSERVE = 0, MODE_ALERT = 1, MODE_ENFORCE = 2 };
enum { DNS_OFF = 0, DNS_LISTED = 1, DNS_ANY = 2 };
enum { CG_GOVERNED = 1, CG_EXEMPT = 2, CG_PENDING = 3 };
enum { ACT_OBSERVED = 1, ACT_ALERTED = 2, ACT_BLOCKED = 3, ACT_ALLOWED = 4 };
enum { KIND_CONNECT = 1, KIND_SEND = 2, KIND_SOCKET = 3, KIND_PACKET = 4, KIND_INGRESS = 5, KIND_FAMILY = 7 };
/* attempts to leave the cgroup or to switch the sensor off (the tamper hooks) */
enum {
	KIND_CGROUP_WRITE = 8,  /* a write to cgroupfs: cgroup.procs, clone3 into a cgroup, mkdir, ... */
	KIND_BPF          = 9,  /* the bpf() system call */
	KIND_SIGNAL       = 10, /* a signal to the sensor */
	KIND_TRACE        = 11, /* ptrace or /proc access to the sensor */
	KIND_KERNEL_LOAD  = 12, /* a kernel module, a kexec image or an IMA policy */
	KIND_BPFFS_WRITE  = 13, /* a write to bpffs: the sensor's pinned hooks */
	/* the protected places (the protect hooks) */
	KIND_FILE_WRITE   = 14, /* changed, made, removed, renamed or linked */
	KIND_SECRET_READ  = 15, /* opened a secret */
	KIND_CONTROL_SOCK = 16, /* connected to one of the host's control sockets */
	KIND_MOUNT        = 17, /* mount, move a mount, unmount */
	/* the agent's own rules (file_rules): outside them, observed or refused */
	KIND_WRITE        = 18, /* a change outside the directories it may write */
	KIND_EXEC         = 19, /* a program it may not run */
	/* the organization's own places (place_sets), whatever the workload's mode */
	KIND_PLACE        = 20, /* a protected path: refused, or observed (P_WATCH) */
	KIND_TRAP         = 21, /* a trap: nothing the agent does leads there */
};

/* file_cfg.files / .exec */
enum { RULES_OFF = 0, RULES_OBSERVE = 1, RULES_ENFORCE = 2 };

/* What a protected inode (and everything under it) or name forbids. */
enum {
	P_WRITE     = 1,  /* change, make, remove, rename, link, chmod, chown, truncate */
	P_READ      = 2,  /* open at all */
	P_CONNECT   = 4,  /* connect to (a unix socket) */
	P_ROOT_ONLY = 8,  /* P_CONNECT applies to processes running as root only */
	P_WORKDIR   = 16, /* a name anywhere (.env): not under the workload's working directory */
	P_PLACE     = 32, /* an organization's protected path: neither opened nor changed */
	P_TRAP      = 64, /* the same, and it is a trap */
	P_WATCH     = 128, /* an organization's path that is only observed: reported, not refused */
};
#define PROTECT_DEPTH 32 /* directories walked up from a file */
#define NAME_LEN 256
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_EXEC 0x20
#define S_IFMT 00170000
#define S_IFREG 0100000
#define PROC_SUPER_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define EV_FILE 5
#define FILE_NAMES 16
#define FILE_NAME_LEN 64
/* file_event.flags */
#define FE_COMPLETE 1 /* the names reach the root of the file system */
#define FE_CUT 2      /* a name was longer than FILE_NAME_LEN - 1 */

#define MAY_WRITE 0x2
#define MAY_APPEND 0x8
#define CGROUP_SUPER_MAGIC 0x27e0eb
#define CGROUP2_SUPER_MAGIC 0x63677270
#define BPF_FS_MAGIC 0xcafe4a11
/* What a process may not load into the kernel, by the running kernel's own
 * numbers (CO-RE: relocated against its BTF when the program is loaded). */
enum kernel_read_file_id {
	READING_MODULE = 2,
	READING_KEXEC_IMAGE = 3,
	READING_KEXEC_INITRAMFS = 4,
	READING_POLICY = 5,
};
enum kernel_load_data_id {
	LOADING_MODULE = 2,
	LOADING_KEXEC_IMAGE = 3,
	LOADING_KEXEC_INITRAMFS = 4,
	LOADING_POLICY = 5,
};
#define ENUM_VALUE(type, name) __builtin_preserve_enum_value(*(typeof(enum type) *)name, 1)
enum { EV_VIOLATION = 1, EV_MKDIR = 2, EV_RMDIR = 3, EV_ALLOWED = 4 };
enum { DIR_EGRESS = 0, DIR_INGRESS = 1 };
enum { CLS_NONE = 0, CLS_GOVERNED = 1, CLS_HOLD = 2 };
enum { NOTE_UNKNOWN = 0, NOTE_FREE = 1, NOTE_GOVERNED = 2, NOTE_PENDING = 3 };
enum {
        STAT_EVENTS_LOST = 0,
        STAT_MKDIR_LOST  = 1,
        STAT_ALLOWED     = 2,   /* governed decision, kernel let it through */
        STAT_DENIED      = 3,   /* governed decision, kernel refused it */
        STAT_OBSERVED    = 4,   /* governed decision, outside policy but not blocked */
        STAT_MAX         = 5,
};

#define WL_DNS_V6 0x1

/* Every Nth allowed connect is sampled into the activity ring, per CPU.
 * Power of two: the modulo compiles to a single AND. */
#define ALLOWED_SAMPLE_EVERY 256

struct cg_entry {
	__u32 wid;
	__u32 kind;
	__u64 since; /* CG_PENDING: when, bpf_ktime_get_ns */
};

struct wl_key {
	__u32 gen;
	__u32 wid;
};

struct wl_cfg {
	__u8 mode;
	__u8 isolated;
	__u8 dns;
	__u8 flags;
	__u16 dns_port; /* the daemon's DNS proxy for this workload, 127.0.0.1 / ::1 */
	__u16 pad;
};

/* LPM keys: everything before the address is matched exactly (96 bits),
 * the address by prefix. port 0 = any port. */
struct lpm4 {
	__u32 prefixlen;
	__u32 gen;
	__u32 wid;
	__u8 dir;
	__u8 proto;
	__u16 port;
	__u8 addr[4];
};

struct lpm6 {
	__u32 prefixlen;
	__u32 gen;
	__u32 wid;
	__u8 dir;
	__u8 proto;
	__u16 port;
	__u8 addr[16];
};

struct globals {
	__u32 gen;
	__u32 epoch; /* bumped by the daemon when cgroups/uids change: sockets re-classify */
};

struct sk_note {
	__u32 epoch;
	__u32 wid;
	__u8 state;
	__u8 dns_redir;
	__u16 dns_port;
	__u16 orig_port;
	__u8 orig_v6;
	__u8 pad;
	__u32 orig_ip4;
	__u32 orig_ip6[4];
	__u64 since;
};

struct rl_key {
	__u32 wid;
	__u8 action;
	__u8 kind;
	__u8 proto;
	__u8 family;
	__u16 port;
	__u8 isolated;
	__u8 pad;
	__u8 addr[16];
};

struct rl_val {
	__u64 last;
	__u64 suppressed;
};

struct event {
	__u8 type;
	__u8 action;
	__u8 kind;
	__u8 proto;
	__u8 family;
	__u8 isolated;
	__u16 port;
	__u32 wid;
	__u32 pid;
	__u32 uid;
	__u32 count;
	__u64 cgid;
	__u8 addr[16];
	char comm[16];
	/* Kernel monotonic time at the moment of the decision. The daemon
	 * converts this to a wall-clock time so the UI shows when it
	 * happened, not when the batch was flushed. */
	__u64 ts_ns;
};

struct mkdir_event {
	__u8 type;
	__u8 pad[7];
	__u64 cgid;
	char path[PATH_LEN];
};

struct path_buf {
	char path[PATH_LEN];
};

struct pkt {
	__u8 v6;
	__u8 proto;
	__u8 syn_only;
	__u8 first_frag;
	__u16 sport;
	__u16 dport;
	__u8 saddr[16];
	__u8 daddr[16];
};

struct cls {
	__u32 wid;
	__u32 kind;
	__u64 cgid;
};

/* the sensor's own process: never held by the tamper hooks */
struct self_cfg {
	__u32 tgid;
	__u32 pad;
};

/* a protected inode: a directory protects everything under it */
struct inode_key {
	__u32 dev; /* the kernel's dev_t of its file system (MKDEV: major << 20 | minor) */
	__u32 pad;
	__u64 ino;
};

/* a protected name in a directory (it need not exist, and keeps its
 * protection when the file is replaced); dev 0, dir 0: the name anywhere */
struct name_key {
	__u32 dev;
	__u32 pad;
	__u64 dir;
	__u64 name; /* FNV-1a 64 of the name */
};

/* a workload's working directory (P_WORKDIR names are allowed under it) */
struct workdir_key {
	__u32 wid;
	__u32 dev;
	__u64 ino;
};

/* a file event: a protected place refused, or a write or a program outside
 * the agent's rules (observed or refused). names: the path's names from
 * the file (or directory) up to the root of its file system (dev) */
struct file_event {
	__u8 type;
	__u8 action;
	__u8 kind;
	__u8 depth; /* names[0..depth) are set */
	__u32 wid;
	__u32 pid;
	__u32 uid;
	__u32 dev;
	__u8 flags; /* FE_* */
	__u8 pad[3];
	__u64 cgid;
	__u64 ts_ns;
	__u64 ino; /* 0: not there yet */
	char comm[16];
	char names[FILE_NAMES][FILE_NAME_LEN];
};

/* the agent's own file and program rules, per workload */
struct file_cfg {
	__u8 files; /* RULES_*: changes outside write_allow */
	__u8 exec;  /* RULES_*: programs outside exec_allow / exec_names */
	__u8 pad[2];
};

/* a program a workload may run, by its name in its directory */
struct exec_name_key {
	__u32 wid;
	__u32 dev;
	__u64 dir;
	__u64 name;
};
const struct file_event *unused_file_event __attribute__((unused));

/* keeps the event layouts in the object's BTF, for the daemon's layout test */
const struct event *unused_event __attribute__((unused));
const struct mkdir_event *unused_mkdir_event __attribute__((unused));

/* ------------------------------------------------------------------ maps */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, struct cg_entry);
	__uint(max_entries, 65536);
} cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 4096);
} uids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct wl_key);
	__type(value, struct wl_cfg);
	__uint(max_entries, 8192);
} workloads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm4);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm6);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct globals);
	__uint(max_entries, 1);
} globals SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__type(key, int);
	__type(value, struct sk_note);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} notes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct rl_key);
	__type(value, struct rl_val);
	__uint(max_entries, 16384);
} ratelimit SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* cgroup paths ("/system.slice/x.service") a workload names literally,
 * FNV-1a 64 -> workload id; and parents whose new children wait (pending)
 * for the daemon to match them against wildcard patterns. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u32);
	__uint(max_entries, 4096);
} literal_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u8);
	__uint(max_entries, 4096);
} watch_parents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct path_buf);
	__uint(max_entries, 1);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, STAT_MAX);
} stats SEC(".maps");

/* Per-CPU tick for the allowed-connect sampler. Each CPU owns its cell,
 * so the increment needs no atomic and no lock. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} sample_tick SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct self_cfg);
	__uint(max_entries, 1);
} sensor_self SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct inode_key);
	__type(value, __u32);
	__uint(max_entries, 8192);
} protect_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct name_key);
	__type(value, __u32);
	__uint(max_entries, 8192);
} protect_names SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct workdir_key);
	__type(value, __u8);
	__uint(max_entries, 4096);
} workdirs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct file_cfg);
	__uint(max_entries, 8192);
} file_rules SEC(".maps");

/* the directories a workload may change (each covers what is under it, on
 * its own file system), and the programs it may run: {wid, dev, inode} */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct workdir_key);
	__type(value, __u8);
	__uint(max_entries, 16384);
} write_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct workdir_key);
	__type(value, __u8);
	__uint(max_entries, 16384);
} exec_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct exec_name_key);
	__type(value, __u8);
	__uint(max_entries, 16384);
} exec_names SEC(".maps");

/* The organization's own places. Workloads held to the same places share one
 * set (place_sets: workload -> set), so a list for a thousand agents is kept
 * once. In the two maps below the key's wid is the set. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 8192);
} place_sets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct workdir_key);
	__type(value, __u32);
	__uint(max_entries, 16384);
} place_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct exec_name_key);
	__type(value, __u32);
	__uint(max_entries, 16384);
} place_names SEC(".maps");

/* --------------------------------------------------------------- helpers */

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		*v += 1;
}

static __always_inline struct globals *get_globals(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&globals, &zero);
}

/* CLS_NONE: not governed (or exempt); CLS_GOVERNED: c->wid; CLS_HOLD: a new
 * cgroup the daemon has not matched yet - refuse for now. */
static __always_inline int resolve(struct cg_entry *e, struct cls *c)
{
	if (e->kind == CG_EXEMPT)
		return CLS_NONE;
	if (e->kind == CG_PENDING) {
		if (bpf_ktime_get_ns() - e->since < PENDING_NS)
			return CLS_HOLD;
		return CLS_NONE; /* the daemon did not answer in time: it is not running */
	}
	c->wid = e->wid;
	c->kind = e->kind;
	return CLS_GOVERNED;
}

/* The calling task: the deepest of its cgroups the daemon named, then its
 * real uid. */
static __always_inline int classify_task(struct cls *c)
{
	c->cgid = bpf_get_current_cgroup_id();
#pragma unroll
	for (int lvl = MAX_LEVEL - 1; lvl >= 1; lvl--) {
		__u64 id = bpf_get_current_ancestor_cgroup_id(lvl);
		if (!id)
			continue;
		struct cg_entry *e = bpf_map_lookup_elem(&cgroups, &id);
		if (e)
			return resolve(e, c);
	}
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 *w = bpf_map_lookup_elem(&uids, &uid);
	if (w) {
		c->wid = *w;
		c->kind = CG_GOVERNED;
		return CLS_GOVERNED;
	}
	return CLS_NONE;
}

/* A packet: by the cgroup its socket was created in, and the socket's uid;
 * cached on the socket until the daemon changes cgroups/uids (epoch). */
static __always_inline int classify_skb(struct __sk_buff *skb, struct cls *c, __u32 epoch)
{
	struct bpf_sock *sk = skb->sk;
	struct sk_note *n = 0;
	if (!sk)
		return CLS_NONE;
	sk = bpf_sk_fullsock(sk);
	if (sk)
		n = bpf_sk_storage_get(&notes, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (n && n->epoch == epoch && n->state != NOTE_UNKNOWN) {
		if (n->state == NOTE_FREE)
			return CLS_NONE;
		if (n->state == NOTE_PENDING) {
			if (bpf_ktime_get_ns() - n->since < PENDING_NS)
				return CLS_HOLD;
			return CLS_NONE;
		}
		c->wid = n->wid;
		c->kind = CG_GOVERNED;
		c->cgid = bpf_skb_cgroup_id(skb);
		return CLS_GOVERNED;
	}

	int r = CLS_NONE;
	__u8 state = NOTE_FREE;
	__u64 since = 0;
	c->cgid = bpf_skb_cgroup_id(skb);
	int found = 0;
#pragma unroll
	for (int lvl = MAX_LEVEL - 1; lvl >= 1; lvl--) {
		if (found)
			break;
		__u64 id = bpf_skb_ancestor_cgroup_id(skb, lvl);
		if (!id)
			continue;
		struct cg_entry *e = bpf_map_lookup_elem(&cgroups, &id);
		if (!e)
			continue;
		found = 1;
		if (e->kind == CG_EXEMPT) {
			r = CLS_NONE;
		} else if (e->kind == CG_PENDING) {
			state = NOTE_PENDING;
			since = e->since;
			r = bpf_ktime_get_ns() - e->since < PENDING_NS ? CLS_HOLD : CLS_NONE;
		} else {
			c->wid = e->wid;
			c->kind = CG_GOVERNED;
			state = NOTE_GOVERNED;
			r = CLS_GOVERNED;
		}
	}
	if (!found) {
		__u32 uid = bpf_get_socket_uid(skb);
		__u32 *w = bpf_map_lookup_elem(&uids, &uid);
		if (w) {
			c->wid = *w;
			c->kind = CG_GOVERNED;
			state = NOTE_GOVERNED;
			r = CLS_GOVERNED;
		}
	}
	if (n) {
		n->epoch = epoch;
		n->state = state;
		n->wid = c->wid;
		n->since = since;
	}
	return r;
}

static __always_inline int policy_allows(__u32 gen, __u32 wid, __u8 dir, __u8 proto, __u16 port, int v6,
					 const __u8 *addr)
{
	if (!v6) {
		struct lpm4 k = {.prefixlen = 96 + 32, .gen = gen, .wid = wid, .dir = dir, .proto = proto, .port = port};
		__builtin_memcpy(k.addr, addr, 4);
		if (bpf_map_lookup_elem(&allow4, &k))
			return 1;
		k.port = 0;
		return bpf_map_lookup_elem(&allow4, &k) != 0;
	}
	struct lpm6 k = {.prefixlen = 96 + 128, .gen = gen, .wid = wid, .dir = dir, .proto = proto, .port = port};
	__builtin_memcpy(k.addr, addr, 16);
	if (bpf_map_lookup_elem(&allow6, &k))
		return 1;
	k.port = 0;
	return bpf_map_lookup_elem(&allow6, &k) != 0;
}

/* One event per distinct (workload, action, kind, destination) per second at
 * most; repeats in between are counted into the next one. */
static __always_inline void emit(struct cls *c, __u8 action, __u8 kind, __u8 proto, __u8 family, __u16 port,
				 const __u8 *addr, __u8 isolated, __u32 uid, int task)
{
	struct rl_key k = {.wid = c->wid, .action = action, .kind = kind, .proto = proto, .family = family,
			   .port = port, .isolated = isolated};
	if (addr)
		__builtin_memcpy(k.addr, addr, 16);
	__u64 now = bpf_ktime_get_ns();
	__u32 count = 1;
	struct rl_val *v = bpf_map_lookup_elem(&ratelimit, &k);
	if (v) {
		if (now - v->last < EVENT_GAP_NS) {
			__sync_fetch_and_add(&v->suppressed, 1);
			return;
		}
		count = (__u32)v->suppressed + 1;
		v->last = now;
		v->suppressed = 0;
	} else {
		struct rl_val nv = {.last = now};
		bpf_map_update_elem(&ratelimit, &k, &nv, BPF_ANY);
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_EVENTS_LOST);
		return;
	}
	e->type = EV_VIOLATION;
	e->action = action;
	e->kind = kind;
	e->proto = proto;
	e->family = family;
	e->isolated = isolated;
	e->port = port;
	e->wid = c->wid;
	e->count = count;
	e->cgid = c->cgid;
	e->ts_ns = bpf_ktime_get_ns();
	__builtin_memcpy(e->addr, k.addr, 16);
	if (task) {
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = (__u32)bpf_get_current_uid_gid();
		bpf_get_current_comm(e->comm, sizeof(e->comm));
	} else {
		e->pid = 0;
		e->uid = uid;
		__builtin_memset(e->comm, 0, sizeof(e->comm));
	}
	bpf_ringbuf_submit(e, 0);
}
/* Emit a sampled "allowed connect" into the same ring the violations use.
 * Carries EV_ALLOWED/ACT_ALLOWED so consumers can route it to the activity
 * feed. The sampler itself is the rate limit: one in ALLOWED_SAMPLE_EVERY. */
static __always_inline void emit_allowed_sample(struct cls *c, __u8 kind, __u8 proto, __u8 family,
                                                __u16 port, const __u8 *addr, int task)
{
    __u32 zero = 0;
    __u64 *tick = bpf_map_lookup_elem(&sample_tick, &zero);
    if (!tick)
        return;
    *tick += 1;
    if (*tick & (ALLOWED_SAMPLE_EVERY - 1))
        return;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return; /* a dropped sample is not a lost violation */

    e->type = EV_ALLOWED;
    e->action = ACT_ALLOWED;
    e->kind = kind;
    e->proto = proto;
    e->family = family;
    e->isolated = 0;
    e->port = port;
    e->wid = c->wid;
    e->count = 1;
    e->cgid = c->cgid;
	e->ts_ns = bpf_ktime_get_ns();
    if (addr)
        __builtin_memcpy(e->addr, addr, 16);
    if (task) {
        e->pid = bpf_get_current_pid_tgid() >> 32;
        e->uid = (__u32)bpf_get_current_uid_gid();
        bpf_get_current_comm(e->comm, sizeof(e->comm));
    } else {
        e->pid = 0;
        e->uid = 0;
        __builtin_memset(e->comm, 0, sizeof(e->comm));
    }
    bpf_ringbuf_submit(e, 0);
}


static __always_inline __u8 action_for(struct wl_cfg *w)
{
	if (w->isolated || w->mode == MODE_ENFORCE)
		return ACT_BLOCKED;
	return w->mode == MODE_ALERT ? ACT_ALERTED : ACT_OBSERVED;
}

static __always_inline int is_v4_mapped(const __u8 *a)
{
	return a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 && a[5] == 0 && a[6] == 0 &&
	       a[7] == 0 && a[8] == 0 && a[9] == 0 && a[10] == 0xff && a[11] == 0xff;
}

static __always_inline int is_loopback(int v6, const __u8 *a)
{
	if (!v6)
		return a[0] == 127;
	for (int i = 0; i < 15; i++)
		if (a[i])
			return 0;
	return a[15] == 1;
}

static __always_inline struct wl_cfg *workload_of(struct globals *g, __u32 wid)
{
	struct wl_key k = {.gen = g->gen, .wid = wid};
	return bpf_map_lookup_elem(&workloads, &k);
}

/* ------------------------------------------------- connect / sendmsg hooks */

static __always_inline int on_addr(struct bpf_sock_addr *ctx, int v6, __u8 kind)
{
	struct cls c = {};
	int r = classify_task(&c);
	if (r == CLS_NONE)
		return 1;
	if (r == CLS_HOLD)
		return 0;
	struct globals *g = get_globals();
	if (!g)
		return 0;
	struct wl_cfg *w = workload_of(g, c.wid);
	if (!w) {
		stat_inc(STAT_DENIED); /* governed, but not in the policy in force: fail closed */
		return 0;
	}

	__u8 proto = ctx->type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
	__u8 a[16] = {};
	int fam6 = 0;
	if (v6) {
		__u32 w0 = ctx->user_ip6[0], w1 = ctx->user_ip6[1], w2 = ctx->user_ip6[2], w3 = ctx->user_ip6[3];
		__builtin_memcpy(a, &w0, 4);
		__builtin_memcpy(a + 4, &w1, 4);
		__builtin_memcpy(a + 8, &w2, 4);
		__builtin_memcpy(a + 12, &w3, 4);
		if (is_v4_mapped(a)) {
			__builtin_memcpy(a, &w3, 4);
			__builtin_memset(a + 4, 0, 12);
		} else {
			fam6 = 1;
		}
	} else {
		__u32 ip = ctx->user_ip4;
		__builtin_memcpy(a, &ip, 4);
	}
	__u16 port = bpf_ntohs((__u16)ctx->user_port);
	__u8 family = fam6 ? AF_INET6 : AF_INET;

	if (w->isolated) {
		stat_inc(STAT_DENIED);
		emit(&c, ACT_BLOCKED, kind, proto, family, port, a, 1, 0, 1);
		return 0;
	}

	if (port == 53 && w->dns != DNS_OFF) {
		int can = w->dns_port && (!fam6 || (w->flags & WL_DNS_V6));
		if (!can) {
			__u8 act = action_for(w);
			if (act == ACT_BLOCKED)
				stat_inc(STAT_DENIED);
			else
				stat_inc(STAT_OBSERVED);
			emit(&c, act, kind, proto, family, port, a, 0, 0, 1);
			return act != ACT_BLOCKED;
		}
		stat_inc(STAT_ALLOWED);
		struct sk_note *n = 0;
		if (ctx->sk)
			n = bpf_sk_storage_get(&notes, ctx->sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (n) {
			n->dns_redir = 1;
			n->dns_port = w->dns_port;
			n->orig_port = port;
			n->orig_v6 = v6;
			if (v6) {
				n->orig_ip6[0] = ctx->user_ip6[0];
				n->orig_ip6[1] = ctx->user_ip6[1];
				n->orig_ip6[2] = ctx->user_ip6[2];
				n->orig_ip6[3] = ctx->user_ip6[3];
			} else {
				n->orig_ip4 = ctx->user_ip4;
			}
		}
		if (!v6) {
			ctx->user_ip4 = bpf_htonl(0x7f000001);
		} else if (!fam6) {
			ctx->user_ip6[0] = 0;
			ctx->user_ip6[1] = 0;
			ctx->user_ip6[2] = bpf_htonl(0x0000ffff);
			ctx->user_ip6[3] = bpf_htonl(0x7f000001);
		} else {
			ctx->user_ip6[0] = 0;
			ctx->user_ip6[1] = 0;
			ctx->user_ip6[2] = 0;
			ctx->user_ip6[3] = bpf_htonl(1);
		}
		ctx->user_port = bpf_htons(w->dns_port);
		return 1;
	}

	if (policy_allows(g->gen, c.wid, DIR_EGRESS, proto, port, fam6, a)) {
		stat_inc(STAT_ALLOWED);
            emit_allowed_sample(&c, kind, proto, family, port, a, 1);
		return 1;
	}
	__u8 act = action_for(w);
	if (act == ACT_BLOCKED)
		stat_inc(STAT_DENIED);
	else
		stat_inc(STAT_OBSERVED);
	emit(&c, act, kind, proto, family, port, a, 0, 0, 1);
	return act != ACT_BLOCKED;
}

SEC("cgroup/connect4")
int pvz_connect4(struct bpf_sock_addr *ctx)
{
	return on_addr(ctx, 0, KIND_CONNECT);
}

SEC("cgroup/connect6")
int pvz_connect6(struct bpf_sock_addr *ctx)
{
	return on_addr(ctx, 1, KIND_CONNECT);
}

SEC("cgroup/sendmsg4")
int pvz_sendmsg4(struct bpf_sock_addr *ctx)
{
	return on_addr(ctx, 0, KIND_SEND);
}

SEC("cgroup/sendmsg6")
int pvz_sendmsg6(struct bpf_sock_addr *ctx)
{
	return on_addr(ctx, 1, KIND_SEND);
}

/* An answer from the DNS proxy is shown as coming from the server the
 * process asked (resolvers check that). Must return 1. */
static __always_inline int restore_addr(struct bpf_sock_addr *ctx, int v6)
{
	if (!ctx->sk)
		return 1;
	struct sk_note *n = bpf_sk_storage_get(&notes, ctx->sk, 0, 0);
	if (!n || !n->dns_redir)
		return 1;
	if (bpf_ntohs((__u16)ctx->user_port) != n->dns_port)
		return 1;
	if (!v6) {
		if (ctx->user_ip4 != bpf_htonl(0x7f000001) || n->orig_v6)
			return 1;
		ctx->user_ip4 = n->orig_ip4;
	} else {
		if (!n->orig_v6)
			return 1;
		__u32 w3 = ctx->user_ip6[3];
		if (w3 != bpf_htonl(1) && w3 != bpf_htonl(0x7f000001))
			return 1;
		ctx->user_ip6[0] = n->orig_ip6[0];
		ctx->user_ip6[1] = n->orig_ip6[1];
		ctx->user_ip6[2] = n->orig_ip6[2];
		ctx->user_ip6[3] = n->orig_ip6[3];
	}
	ctx->user_port = bpf_htons(n->orig_port);
	return 1;
}

SEC("cgroup/recvmsg4")
int pvz_recvmsg4(struct bpf_sock_addr *ctx)
{
	return restore_addr(ctx, 0);
}

SEC("cgroup/recvmsg6")
int pvz_recvmsg6(struct bpf_sock_addr *ctx)
{
	return restore_addr(ctx, 1);
}

SEC("cgroup/getpeername4")
int pvz_getpeername4(struct bpf_sock_addr *ctx)
{
	return restore_addr(ctx, 0);
}

SEC("cgroup/getpeername6")
int pvz_getpeername6(struct bpf_sock_addr *ctx)
{
	return restore_addr(ctx, 1);
}

/* ------------------------------------------------------------ sock_create */

SEC("cgroup/sock_create")
int pvz_sock_create(struct bpf_sock *ctx)
{
	struct cls c = {};
	int r = classify_task(&c);
	if (r == CLS_NONE)
		return 1;
	if (r == CLS_HOLD)
		return 0;
	struct globals *g = get_globals();
	if (!g)
		return 0;
	struct wl_cfg *w = workload_of(g, c.wid);
	if (!w)
		return 0;
	__u32 type = ctx->type, protocol = ctx->protocol;
	__u8 family = (__u8)ctx->family;
	if (!w->isolated) {
		if (type == SOCK_STREAM && (protocol == 0 || protocol == IPPROTO_TCP))
			return 1;
		if (type == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP))
			return 1;
	}
	__u8 act = action_for(w);
	emit(&c, act, KIND_SOCKET, (__u8)protocol, family, (__u16)type, 0, w->isolated, 0, 1);
	return act != ACT_BLOCKED;
}

/* ----------------------------------------------------------- packet hooks */

static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 h[20];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)))
			return -1;
		__u32 ihl = (h[0] & 0x0f) * 4;
		if (ihl < 20)
			return -1;
		p->v6 = 0;
		p->proto = h[9];
		__u16 frag = ((__u16)h[6] << 8) | h[7];
		p->first_frag = (frag & 0x1fff) == 0;
		__builtin_memcpy(p->saddr, h + 12, 4);
		__builtin_memcpy(p->daddr, h + 16, 4);
		if (!p->first_frag)
			return 0;
		if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
			__u8 l4[14];
			__u32 len = p->proto == IPPROTO_TCP ? 14 : 4;
			if (ihl > 60)
				return -1;
			if (len == 14) {
				if (bpf_skb_load_bytes(skb, ihl, l4, 14))
					return -1;
				p->syn_only = (l4[13] & 0x12) == 0x02;
			} else {
				if (bpf_skb_load_bytes(skb, ihl, l4, 4))
					return -1;
			}
			p->sport = ((__u16)l4[0] << 8) | l4[1];
			p->dport = ((__u16)l4[2] << 8) | l4[3];
		}
		return 0;
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 h[40];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)))
			return -1;
		p->v6 = 1;
		p->first_frag = 1;
		__builtin_memcpy(p->saddr, h + 8, 16);
		__builtin_memcpy(p->daddr, h + 24, 16);
		__u8 next = h[6];
		__u32 off = 40;
		if (next == IPPROTO_FRAGMENT) {
			__u8 f[8];
			if (bpf_skb_load_bytes(skb, off, f, 8))
				return -1;
			__u16 fo = ((__u16)f[2] << 8) | f[3];
			p->first_frag = (fo & 0xfff8) == 0;
			next = f[0];
			off += 8;
		}
		p->proto = next;
		if (!p->first_frag)
			return 0;
		if (next == IPPROTO_TCP) {
			__u8 l4[14];
			if (bpf_skb_load_bytes(skb, off, l4, 14))
				return -1;
			p->syn_only = (l4[13] & 0x12) == 0x02;
			p->sport = ((__u16)l4[0] << 8) | l4[1];
			p->dport = ((__u16)l4[2] << 8) | l4[3];
		} else if (next == IPPROTO_UDP) {
			__u8 l4[4];
			if (bpf_skb_load_bytes(skb, off, l4, 4))
				return -1;
			p->sport = ((__u16)l4[0] << 8) | l4[1];
			p->dport = ((__u16)l4[2] << 8) | l4[3];
		}
		return 0;
	}
	return -1;
}

static __always_inline int skb_hook(struct __sk_buff *skb, int ingress)
{
	struct globals *g = get_globals();
	if (!g)
		return 1;
	struct cls c = {};
	int r = classify_skb(skb, &c, g->epoch);
	if (r == CLS_NONE)
		return 1;
	if (r == CLS_HOLD)
		return 0;
	struct wl_cfg *w = workload_of(g, c.wid);
	if (!w)
		return 0;

	struct pkt p = {};
	__u32 uid = bpf_get_socket_uid(skb);
	if (parse(skb, &p) < 0) {
		/* not IP, or truncated: nothing a governed socket should send */
		if (w->isolated || w->mode == MODE_ENFORCE)
			return 0;
		return 1;
	}
	__u8 family = p.v6 ? AF_INET6 : AF_INET;
	__u8 kind = ingress ? KIND_INGRESS : KIND_PACKET;
	const __u8 *peer = ingress ? p.saddr : p.daddr;

	if (w->isolated) {
		emit(&c, ACT_BLOCKED, kind, p.proto, family, p.dport, peer, 1, uid, 0);
		return 0;
	}
	if (!p.first_frag)
		return 1; /* the first fragment carried the ports and was judged */

	int ok = 0;
	__u16 shown = p.dport;
	if (!ingress) {
		if (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP) {
			if (w->dns_port && p.dport == w->dns_port && is_loopback(p.v6, p.daddr))
				ok = 1;
			else if (policy_allows(g->gen, c.wid, DIR_EGRESS, p.proto, p.dport, p.v6, p.daddr))
				ok = 1;
			else if (policy_allows(g->gen, c.wid, DIR_INGRESS, p.proto, p.sport, p.v6, p.daddr))
				ok = 1; /* the reply side of a connection the workload may accept */
		}
		/* outside enforce mode the connect/sendmsg hooks already reported it */
		if (!ok && w->mode != MODE_ENFORCE)
			return 1;
	} else {
		if (p.proto == IPPROTO_TCP) {
			if (!p.syn_only)
				ok = 1; /* a connection the workload made or was allowed to accept */
			else
				ok = policy_allows(g->gen, c.wid, DIR_INGRESS, IPPROTO_TCP, p.dport, p.v6, p.saddr);
		} else if (p.proto == IPPROTO_UDP) {
			if (w->dns_port && p.sport == w->dns_port && is_loopback(p.v6, p.saddr))
				ok = 1;
			else if (policy_allows(g->gen, c.wid, DIR_EGRESS, IPPROTO_UDP, p.sport, p.v6, p.saddr))
				ok = 1; /* an answer from a destination the workload may reach */
			else
				ok = policy_allows(g->gen, c.wid, DIR_INGRESS, IPPROTO_UDP, p.dport, p.v6, p.saddr);
		}
	}
	if (ok)
		return 1;
	__u8 act = action_for(w);
	emit(&c, act, kind, p.proto, family, shown, peer, 0, uid, 0);
	return act != ACT_BLOCKED;
}

SEC("cgroup_skb/egress")
int pvz_egress(struct __sk_buff *skb)
{
	return skb_hook(skb, 0);
}

SEC("cgroup_skb/ingress")
int pvz_ingress(struct __sk_buff *skb)
{
	return skb_hook(skb, 1);
}

/* ------------------------------------------------------------------- LSM */

SEC("lsm/socket_create")
int pvz_socket_family(__u64 *ctx)
{
	int family = (int)ctx[0];
	int kern = (int)ctx[3];
	int ret = (int)ctx[4];
	if (ret)
		return ret;
	if (kern)
		return 0;
	if (family == AF_UNIX || family == AF_INET || family == AF_INET6 || family == AF_NETLINK)
		return 0;
	struct cls c = {};
	int r = classify_task(&c);
	if (r == CLS_NONE)
		return 0;
	if (r == CLS_HOLD)
		return -EPERM;
	struct globals *g = get_globals();
	if (!g)
		return -EPERM;
	struct wl_cfg *w = workload_of(g, c.wid);
	if (!w)
		return -EPERM;
	__u8 act = action_for(w);
	emit(&c, act, KIND_FAMILY, (__u8)family, (__u8)family, (__u16)ctx[1], 0, w->isolated, 0, 1);
	return act == ACT_BLOCKED ? -EPERM : 0;
}

/* ------------------------------------------------------------ tamper hooks
 *
 * A governed process - in any mode, and whatever user it runs as - may not
 * leave its cgroup nor switch off what governs it. Observe mode observes
 * what an agent does, not attempts to blind the sensor: these are refused
 * everywhere. Nothing changes for processes that are not governed, nor for
 * the sensor itself. */

struct super_block {
	__u32 s_dev;
	unsigned long s_magic;
} __attribute__((preserve_access_index));

typedef struct {
	__u32 val;
} kuid_t;

struct inode {
	unsigned short i_mode;
	struct super_block *i_sb;
	unsigned long i_ino;
	kuid_t i_uid;
} __attribute__((preserve_access_index));

struct task_struct {
	int tgid;
} __attribute__((preserve_access_index));

static __always_inline __u32 sensor_tgid(void)
{
	__u32 zero = 0;
	struct self_cfg *s = bpf_map_lookup_elem(&sensor_self, &zero);
	return s ? s->tgid : 0;
}

/* -EPERM for a governed caller, with an event; 0 for everyone else. A new
 * cgroup the daemon has not matched yet (CLS_HOLD, at most PENDING_NS) is
 * not held here: it may not be a workload's at all - a container runtime
 * setting up a new container - and a workload's literal paths are governed
 * at creation already (raw_tracepoint/cgroup_mkdir). */
static __always_inline int refuse_governed(__u8 kind)
{
	__u32 self = sensor_tgid();
	if (self && (__u32)(bpf_get_current_pid_tgid() >> 32) == self)
		return 0;
	struct cls c = {};
	if (classify_task(&c) != CLS_GOVERNED)
		return 0;
	stat_inc(STAT_DENIED);
	emit(&c, ACT_BLOCKED, kind, 0, 0, 0, 0, 0, 0, 1);
	return -EPERM;
}

/* the target of a signal or a trace is the sensor */
static __always_inline int is_sensor(struct task_struct *t)
{
	int tgid = 0;
	__u32 self = sensor_tgid();
	if (!self || !t || bpf_probe_read_kernel(&tgid, sizeof(tgid), &t->tgid))
		return 0;
	return (__u32)tgid == self;
}

SEC("lsm/inode_permission")
int pvz_inode_perm(__u64 *ctx)
{
	int mask = (int)ctx[1];
	if (!(mask & (MAY_WRITE | MAY_APPEND)))
		return 0; /* every path lookup passes here: reads leave at once */
	struct inode *inode = (struct inode *)ctx[0];
	struct super_block *sb = 0;
	unsigned long magic = 0;
	if (!inode || bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb) || !sb)
		return 0;
	if (bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic))
		return 0;
	if (magic == CGROUP2_SUPER_MAGIC || magic == CGROUP_SUPER_MAGIC)
		return refuse_governed(KIND_CGROUP_WRITE);
	if (magic == BPF_FS_MAGIC)
		return refuse_governed(KIND_BPFFS_WRITE);
	return 0;
}

SEC("lsm/bpf")
int pvz_bpf(__u64 *ctx)
{
	return refuse_governed(KIND_BPF);
}

SEC("lsm/task_kill")
int pvz_task_kill(__u64 *ctx)
{
	int sig = (int)ctx[2];
	if (!sig || !is_sensor((struct task_struct *)ctx[0]))
		return 0; /* signal 0 only asks whether the process exists */
	return refuse_governed(KIND_SIGNAL);
}

SEC("lsm/ptrace_access_check")
int pvz_ptrace(__u64 *ctx)
{
	if (!is_sensor((struct task_struct *)ctx[0]))
		return 0;
	return refuse_governed(KIND_TRACE);
}

SEC("lsm/kernel_read_file")
int pvz_kernel_read(__u64 *ctx)
{
	int id = (int)ctx[1];
	if (id != ENUM_VALUE(kernel_read_file_id, READING_MODULE) &&
	    id != ENUM_VALUE(kernel_read_file_id, READING_KEXEC_IMAGE) &&
	    id != ENUM_VALUE(kernel_read_file_id, READING_KEXEC_INITRAMFS) &&
	    id != ENUM_VALUE(kernel_read_file_id, READING_POLICY))
		return 0; /* firmware, certificates: the kernel's own business */
	return refuse_governed(KIND_KERNEL_LOAD);
}

SEC("lsm/kernel_load_data")
int pvz_kernel_load(__u64 *ctx)
{
	int id = (int)ctx[0];
	if (id != ENUM_VALUE(kernel_load_data_id, LOADING_MODULE) &&
	    id != ENUM_VALUE(kernel_load_data_id, LOADING_KEXEC_IMAGE) &&
	    id != ENUM_VALUE(kernel_load_data_id, LOADING_KEXEC_INITRAMFS) &&
	    id != ENUM_VALUE(kernel_load_data_id, LOADING_POLICY))
		return 0;
	return refuse_governed(KIND_KERNEL_LOAD);
}

/* ----------------------------------------------------------- protect hooks
 *
 * The places a governed process may not touch (any mode, any user): the
 * daemon names them by inode - a directory for everything under it - and by
 * name in a directory, so a file that does not exist yet or is replaced is
 * covered too (protect_inodes, protect_names). An inode is the file itself,
 * whatever path, symlink or bind mount leads to it. */

#define RESERVED_WORKLOADS 0xFFFFFF00U /* the sensor's own (its egress proxy) */

struct qstr {
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
	struct super_block *d_sb;
} __attribute__((preserve_access_index));

struct vfsmount;

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
	struct path f_path;
	unsigned int f_mode;
} __attribute__((preserve_access_index));

struct sock;

struct socket {
	struct sock *sk;
} __attribute__((preserve_access_index));

struct unix_sock {
	struct path path;
} __attribute__((preserve_access_index));

struct name_buf {
	char name[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct name_buf);
	__uint(max_entries, 1);
} name_scratch SEC(".maps");

static __always_inline int inode_key_of(struct inode *inode, struct inode_key *k)
{
	struct super_block *sb = 0;
	unsigned long ino = 0;
	if (!inode || bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb) || !sb)
		return -1;
	if (bpf_probe_read_kernel(&k->dev, sizeof(k->dev), &sb->s_dev))
		return -1;
	if (bpf_probe_read_kernel(&ino, sizeof(ino), &inode->i_ino))
		return -1;
	k->pad = 0;
	k->ino = ino;
	return 0;
}

/* FNV-1a 64 of the dentry's name; 0 when it cannot be read */
static __always_inline __u64 name_hash(struct dentry *d)
{
	__u32 zero = 0;
	const unsigned char *name = 0;
	struct name_buf *b = bpf_map_lookup_elem(&name_scratch, &zero);
	if (!b || bpf_probe_read_kernel(&name, sizeof(name), &d->d_name.name) || !name)
		return 0;
	if (bpf_probe_read_kernel_str(b->name, sizeof(b->name), name) <= 0)
		return 0;
	__u64 h = FNV_OFFSET;
	for (int i = 0; i < NAME_LEN; i++) {
		char ch = b->name[i];
		if (!ch)
			break;
		h ^= (__u8)ch;
		h *= FNV_PRIME;
	}
	return h;
}

/* the file is the caller's own: it owns it, and does not run as root */
static __always_inline int own_file(struct dentry *d)
{
	struct inode *inode = 0;
	__u32 owner = 0, uid = (__u32)bpf_get_current_uid_gid();
	if (!uid || bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode) || !inode)
		return 0;
	if (bpf_probe_read_kernel(&owner, sizeof(owner), &inode->i_uid.val))
		return 0;
	return owner == uid;
}

/* What protects the dentry: its name in its directory, its name anywhere
 * (not under the workload's working directory, not the caller's own file),
 * the inodes of it and of every directory above it; and the same for the
 * organization's own places the workload is held to. */
static __always_inline __u32 protection(struct dentry *d, __u32 wid)
{
	struct dentry *parent = 0;
	struct inode *pinode = 0;
	__u32 flags = 0, anywhere = 0, set = 0, *v;
	if (!d || bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent) || !parent)
		return 0;
	v = bpf_map_lookup_elem(&place_sets, &wid);
	if (v)
		set = *v;
	__u64 h = name_hash(d);
	if (h) {
		struct name_key nk = {.name = h};
		v = bpf_map_lookup_elem(&protect_names, &nk);
		if (v)
			anywhere = *v;
		struct inode_key pk = {};
		if (!bpf_probe_read_kernel(&pinode, sizeof(pinode), &parent->d_inode) && !inode_key_of(pinode, &pk)) {
			nk.dev = pk.dev;
			nk.dir = pk.ino;
			v = bpf_map_lookup_elem(&protect_names, &nk);
			if (v)
				flags |= *v;
			if (set) {
				struct exec_name_key sk = {.wid = set, .dev = pk.dev, .dir = pk.ino, .name = h};
				v = bpf_map_lookup_elem(&place_names, &sk);
				if (v)
					flags |= *v;
			}
		}
	}
	int in_workdir = 0;
	struct dentry *cur = d;
	for (int i = 0; i < PROTECT_DEPTH; i++) {
		struct inode *inode = 0;
		struct inode_key k = {};
		if (!bpf_probe_read_kernel(&inode, sizeof(inode), &cur->d_inode) && !inode_key_of(inode, &k)) {
			v = bpf_map_lookup_elem(&protect_inodes, &k);
			if (v)
				flags |= *v;
			if (set) {
				struct workdir_key sk = {.wid = set, .dev = k.dev, .ino = k.ino};
				v = bpf_map_lookup_elem(&place_inodes, &sk);
				if (v)
					flags |= *v;
			}
			if (anywhere) {
				struct workdir_key wk = {.wid = wid, .dev = k.dev, .ino = k.ino};
				if (bpf_map_lookup_elem(&workdirs, &wk))
					in_workdir = 1;
			}
		}
		struct dentry *up = 0;
		if (bpf_probe_read_kernel(&up, sizeof(up), &cur->d_parent) || !up || up == cur)
			break; /* the root of its file system */
		cur = up;
	}
	if (anywhere && !in_workdir && !own_file(d))
		flags |= anywhere;
	return flags & ~(__u32)P_WORKDIR;
}

/* the caller is governed (not the sensor, not its egress proxy): c is set */
static __always_inline int governed(struct cls *c)
{
	__u32 self = sensor_tgid();
	if (self && (__u32)(bpf_get_current_pid_tgid() >> 32) == self)
		return 0;
	if (classify_task(c) != CLS_GOVERNED)
		return 0;
	return c->wid < RESERVED_WORKLOADS;
}

/* One event per (workload, kind, file) per second at most; the path's last
 * names go with it. */
static __always_inline void emit_file(struct cls *c, __u8 action, __u8 kind, struct dentry *d)
{
	struct inode *inode = 0;
	struct inode_key ik = {};
	__u64 id = 0;
	if (d && !bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode) && !inode_key_of(inode, &ik))
		id = ik.ino;
	else if (d)
		id = name_hash(d);
	struct rl_key k = {.wid = c->wid, .action = action, .kind = kind};
	__builtin_memcpy(k.addr, &id, sizeof(id));
	__builtin_memcpy(k.addr + 8, &ik.dev, sizeof(ik.dev));
	__u64 now = bpf_ktime_get_ns();
	struct rl_val *v = bpf_map_lookup_elem(&ratelimit, &k);
	if (v) {
		if (now - v->last < EVENT_GAP_NS) {
			__sync_fetch_and_add(&v->suppressed, 1);
			return;
		}
		v->last = now;
		v->suppressed = 0;
	} else {
		struct rl_val nv = {.last = now};
		bpf_map_update_elem(&ratelimit, &k, &nv, BPF_ANY);
	}

	struct file_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_EVENTS_LOST);
		return;
	}
	e->type = EV_FILE;
	e->action = action;
	e->kind = kind;
	e->depth = 0;
	e->flags = 0;
	e->dev = 0;
	e->wid = c->wid;
	e->cgid = c->cgid;
	e->ts_ns = now;
	e->ino = ik.ino;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	struct super_block *sb = 0;
	if (d && !bpf_probe_read_kernel(&sb, sizeof(sb), &d->d_sb) && sb)
		bpf_probe_read_kernel(&e->dev, sizeof(e->dev), &sb->s_dev);
	struct dentry *cur = d;
	for (int i = 0; i < FILE_NAMES; i++) {
		struct dentry *up = 0;
		const unsigned char *name = 0;
		e->names[i][0] = 0;
		if (!cur || bpf_probe_read_kernel(&up, sizeof(up), &cur->d_parent) || !up)
			break;
		if (up == cur) {
			e->flags |= FE_COMPLETE;
			break;
		}
		if (bpf_probe_read_kernel(&name, sizeof(name), &cur->d_name.name) || !name)
			break;
		long n = bpf_probe_read_kernel_str(e->names[i], FILE_NAME_LEN, name);
		if (n <= 0)
			break;
		if (n >= FILE_NAME_LEN)
			e->flags |= FE_CUT;
		e->depth = i + 1;
		cur = up;
	}
	if (e->depth == FILE_NAMES && cur) {
		struct dentry *up = 0;
		if (!bpf_probe_read_kernel(&up, sizeof(up), &cur->d_parent) && up == cur)
			e->flags |= FE_COMPLETE;
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int refuse(struct cls *c, __u8 kind, struct dentry *d)
{
	stat_inc(STAT_DENIED);
	emit_file(c, ACT_BLOCKED, kind, d);
	return -EPERM;
}

/* Report the observed place d is in, or is: the event names the place, not
 * each file in it. A function of its own, so the kernel verifies it once and
 * not again on every way through the hooks (hence scalars: a dentry's address
 * is one, and everything here is read with bpf_probe_read_kernel). */
__attribute__((noinline)) int observe_place(__u64 dentry, __u32 wid, __u64 cgid)
{
	struct dentry *d = (struct dentry *)dentry, *cur = d;
	__u32 *set = bpf_map_lookup_elem(&place_sets, &wid);
	if (!set || !d)
		return 0;
	struct workdir_key sk = {.wid = *set};
	int found = 0;
	for (int i = 0; i < PROTECT_DEPTH; i++) {
		struct inode *inode = 0;
		struct inode_key k = {};
		if (!bpf_probe_read_kernel(&inode, sizeof(inode), &cur->d_inode) && !inode_key_of(inode, &k)) {
			sk.dev = k.dev;
			sk.ino = k.ino;
			__u32 *v = bpf_map_lookup_elem(&place_inodes, &sk);
			if (v && (*v & P_WATCH)) {
				found = 1;
				break;
			}
		}
		struct dentry *up = 0;
		if (bpf_probe_read_kernel(&up, sizeof(up), &cur->d_parent) || !up || up == cur)
			break;
		cur = up;
	}
	struct cls c = {.wid = wid, .cgid = cgid};
	stat_inc(STAT_OBSERVED);
	emit_file(&c, ACT_OBSERVED, KIND_PLACE, found ? cur : d); /* d: a place being made */
	return 0;
}

/* the organization's own places at d: refused (-EPERM), or only reported */
static __always_inline int at_place(struct cls *c, __u32 p, struct dentry *d)
{
	if (p & (P_PLACE | P_TRAP))
		return refuse(c, p & P_TRAP ? KIND_TRAP : KIND_PLACE, d);
	if (p & P_WATCH) {
		__u64 at = 0;
		if (!bpf_probe_read_kernel(&at, sizeof(at), &d))
			observe_place(at, c->wid, c->cgid);
	}
	return 0;
}

/* ------------------------------------------------------ the agent's rules
 *
 * Its own rules, per workload (file_rules): the directories it may change
 * (write_allow, by inode: each covers what is under it on its own file
 * system) and the programs it may run (exec_allow by inode, exec_names by
 * name in their directory, so an updated program keeps its place). Outside
 * them: observe - the event says where, nothing is refused; enforce - EPERM.
 * Only real files count: not /proc, /sys, cgroupfs or bpffs, not devices,
 * pipes or sockets opened for writing (/dev/null, a terminal). */

static __always_inline struct dentry *parent_of(struct dentry *d)
{
	struct dentry *up = 0;
	if (!d || bpf_probe_read_kernel(&up, sizeof(up), &d->d_parent))
		return 0;
	return up;
}

/* on a file system the rules are about */
static __always_inline int ruled_fs(struct dentry *d)
{
	struct super_block *sb = 0;
	unsigned long magic = 0;
	if (!d || bpf_probe_read_kernel(&sb, sizeof(sb), &d->d_sb) || !sb)
		return 0;
	if (bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic))
		return 0;
	return magic != PROC_SUPER_MAGIC && magic != SYSFS_MAGIC && magic != CGROUP2_SUPER_MAGIC &&
	       magic != CGROUP_SUPER_MAGIC && magic != BPF_FS_MAGIC;
}

static __always_inline int regular_file(struct dentry *d)
{
	struct inode *inode = 0;
	unsigned short mode = 0;
	if (!d || bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode) || !inode)
		return 0;
	if (bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode))
		return 0;
	return (mode & S_IFMT) == S_IFREG;
}

/* d, or a directory above it, is one the workload may change */
static __always_inline int write_allowed(struct dentry *d, __u32 wid)
{
	struct dentry *cur = d;
	for (int i = 0; i < PROTECT_DEPTH; i++) {
		struct inode *inode = 0;
		struct inode_key k = {};
		if (!bpf_probe_read_kernel(&inode, sizeof(inode), &cur->d_inode) && !inode_key_of(inode, &k)) {
			struct workdir_key wk = {.wid = wid, .dev = k.dev, .ino = k.ino};
			if (bpf_map_lookup_elem(&write_allow, &wk))
				return 1;
		}
		struct dentry *up = 0;
		if (bpf_probe_read_kernel(&up, sizeof(up), &cur->d_parent) || !up || up == cur)
			break;
		cur = up;
	}
	return 0;
}

/* the program at d is one the workload may run */
static __always_inline int exec_allowed(struct dentry *d, __u32 wid)
{
	struct inode *inode = 0;
	struct inode_key k = {};
	if (!bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode) && !inode_key_of(inode, &k)) {
		struct workdir_key wk = {.wid = wid, .dev = k.dev, .ino = k.ino};
		if (bpf_map_lookup_elem(&exec_allow, &wk))
			return 1;
	}
	struct dentry *dir = parent_of(d);
	struct inode *dinode = 0;
	struct inode_key dk = {};
	if (!dir || bpf_probe_read_kernel(&dinode, sizeof(dinode), &dir->d_inode) || inode_key_of(dinode, &dk))
		return 0;
	__u64 h = name_hash(d);
	if (!h)
		return 0;
	struct exec_name_key nk = {.wid = wid, .dev = dk.dev, .dir = dk.ino, .name = h};
	return bpf_map_lookup_elem(&exec_names, &nk) != 0;
}

/* outside the rules: observed (0) or refused (-EPERM), the event names report */
static __always_inline int outside(struct cls *c, __u8 mode, __u8 kind, struct dentry *report)
{
	if (mode == RULES_ENFORCE) {
		stat_inc(STAT_DENIED);
		emit_file(c, ACT_BLOCKED, kind, report);
		return -EPERM;
	}
	stat_inc(STAT_OBSERVED);
	emit_file(c, ACT_OBSERVED, kind, report);
	return 0;
}

/* a change at d under the workload's write rules (the event names its directory) */
static __always_inline int rule_write(struct cls *c, struct dentry *d)
{
	struct file_cfg *fc = bpf_map_lookup_elem(&file_rules, &c->wid);
	if (!fc || fc->files == RULES_OFF || !ruled_fs(d) || write_allowed(d, c->wid))
		return 0;
	return outside(c, fc->files, KIND_WRITE, parent_of(d));
}

static __always_inline int rule_exec(struct cls *c, struct dentry *d)
{
	struct file_cfg *fc = bpf_map_lookup_elem(&file_rules, &c->wid);
	if (!fc || fc->exec == RULES_OFF || exec_allowed(d, c->wid))
		return 0;
	return outside(c, fc->exec, KIND_EXEC, d);
}

/* a change at dentry d: made, removed, renamed, linked, chmod, chown,
 * truncated - the protected places, then the workload's write rules */
static __always_inline int guard_change(struct dentry *d, __u32 also, int rules)
{
	struct cls c = {};
	if (!d || !governed(&c))
		return 0;
	__u32 p = protection(d, c.wid);
	if (p & (P_WRITE | also))
		return refuse(&c, KIND_FILE_WRITE, d);
	if (at_place(&c, p, d))
		return -EPERM;
	return rules ? rule_write(&c, d) : 0;
}

SEC("lsm/file_open")
int pvz_file_open(__u64 *ctx)
{
	struct file *f = (struct file *)ctx[0];
	struct cls c = {};
	if (!f || !governed(&c))
		return 0;
	struct dentry *d = 0;
	unsigned int mode = 0;
	if (bpf_probe_read_kernel(&d, sizeof(d), &f->f_path.dentry) || !d)
		return 0;
	if (bpf_probe_read_kernel(&mode, sizeof(mode), &f->f_mode))
		return 0;
	__u32 p = protection(d, c.wid);
	if (p & P_READ)
		return refuse(&c, KIND_SECRET_READ, d);
	if ((p & P_WRITE) && (mode & FMODE_WRITE))
		return refuse(&c, KIND_FILE_WRITE, d);
	if (at_place(&c, p, d))
		return -EPERM;
	if (mode & FMODE_EXEC) {
		int r = rule_exec(&c, d);
		if (r)
			return r;
	}
	if ((mode & FMODE_WRITE) && regular_file(d))
		return rule_write(&c, d);
	return 0;
}

SEC("lsm/inode_create")
int pvz_inode_create(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_mkdir")
int pvz_inode_mkdir(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_mknod")
int pvz_inode_mknod(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_symlink")
int pvz_inode_symlink(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_unlink")
int pvz_inode_unlink(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_rmdir")
int pvz_inode_rmdir(__u64 *ctx)
{
	return guard_change((struct dentry *)ctx[1], 0, 1);
}

SEC("lsm/inode_rename")
int pvz_inode_rename(__u64 *ctx)
{
	int r = guard_change((struct dentry *)ctx[1], 0, 1);
	return r ? r : guard_change((struct dentry *)ctx[3], 0, 1);
}

/* a hard link: never of a protected file (a secret read through another
 * name), nor into a protected place */
SEC("lsm/inode_link")
int pvz_inode_link(__u64 *ctx)
{
	int r = guard_change((struct dentry *)ctx[0], P_READ, 0);
	return r ? r : guard_change((struct dentry *)ctx[2], 0, 1);
}

static __always_inline struct dentry *dentry_of(const struct path *p)
{
	struct dentry *d = 0;
	if (!p || bpf_probe_read_kernel(&d, sizeof(d), &p->dentry))
		return 0;
	return d;
}

SEC("lsm/path_truncate")
int pvz_path_truncate(__u64 *ctx)
{
	return guard_change(dentry_of((const struct path *)ctx[0]), 0, 1);
}

SEC("lsm/path_chmod")
int pvz_path_chmod(__u64 *ctx)
{
	return guard_change(dentry_of((const struct path *)ctx[0]), P_READ, 1);
}

SEC("lsm/path_chown")
int pvz_path_chown(__u64 *ctx)
{
	return guard_change(dentry_of((const struct path *)ctx[0]), P_READ, 1);
}

/* a unix socket bound in the file system that is protected (by its inode) */
static __always_inline int guard_connect(struct sock *other)
{
	struct cls c = {};
	if (!other || !governed(&c))
		return 0;
	struct unix_sock *u = (struct unix_sock *)other;
	struct dentry *d = 0;
	struct inode *inode = 0;
	struct inode_key k = {};
	if (bpf_probe_read_kernel(&d, sizeof(d), &u->path.dentry) || !d)
		return 0; /* abstract or unnamed */
	if (bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode) || inode_key_of(inode, &k))
		return 0;
	__u32 *v = bpf_map_lookup_elem(&protect_inodes, &k);
	if (!v || !(*v & P_CONNECT))
		return 0;
	if ((*v & P_ROOT_ONLY) && (__u32)bpf_get_current_uid_gid() != 0)
		return 0;
	return refuse(&c, KIND_CONTROL_SOCK, d);
}

SEC("lsm/unix_stream_connect")
int pvz_unix_connect(__u64 *ctx)
{
	return guard_connect((struct sock *)ctx[1]);
}

SEC("lsm/unix_may_send")
int pvz_unix_send(__u64 *ctx)
{
	struct socket *other = (struct socket *)ctx[1];
	struct sock *sk = 0;
	if (!other || bpf_probe_read_kernel(&sk, sizeof(sk), &other->sk))
		return 0;
	return guard_connect(sk);
}

/* mounts: a governed process mounts nothing (over a protected place, say),
 * moves no mount and unmounts nothing */
static __always_inline int guard_mount(void)
{
	struct cls c = {};
	if (!governed(&c))
		return 0;
	return refuse(&c, KIND_MOUNT, 0);
}

SEC("lsm/sb_mount")
int pvz_sb_mount(__u64 *ctx)
{
	return guard_mount();
}

SEC("lsm/move_mount")
int pvz_move_mount(__u64 *ctx)
{
	return guard_mount();
}

SEC("lsm/sb_umount")
int pvz_sb_umount(__u64 *ctx)
{
	return guard_mount();
}

/* ------------------------------------------------------------ new cgroups */

struct kernfs_node {
	__u64 id;
} __attribute__((preserve_access_index));

struct cgroup_root {
	int hierarchy_id;
} __attribute__((preserve_access_index));

struct cgroup {
	struct kernfs_node *kn;
	struct cgroup_root *root;
} __attribute__((preserve_access_index));

static __always_inline int dfl_cgroup_id(struct cgroup *cg, __u64 *id)
{
	struct cgroup_root *root = 0;
	struct kernfs_node *kn = 0;
	int hid = -1;
	if (bpf_probe_read_kernel(&root, sizeof(root), &cg->root) || !root)
		return -1;
	if (bpf_probe_read_kernel(&hid, sizeof(hid), &root->hierarchy_id) || hid != 0)
		return -1; /* a cgroup v1 hierarchy */
	if (bpf_probe_read_kernel(&kn, sizeof(kn), &cg->kn) || !kn)
		return -1;
	if (bpf_probe_read_kernel(id, sizeof(*id), &kn->id))
		return -1;
	return 0;
}

SEC("raw_tracepoint/cgroup_mkdir")
int pvz_cgroup_mkdir(struct bpf_raw_tracepoint_args *ctx)
{
	struct cgroup *cg = (struct cgroup *)ctx->args[0];
	const char *path = (const char *)ctx->args[1];
	__u64 id = 0;
	if (dfl_cgroup_id(cg, &id))
		return 0;

	__u32 zero = 0;
	struct path_buf *b = bpf_map_lookup_elem(&scratch, &zero);
	if (!b)
		return 0;
	if (bpf_probe_read_kernel_str(b->path, sizeof(b->path), path) <= 0)
		return 0;

	__u64 h = FNV_OFFSET, parent = FNV_OFFSET;
	for (int i = 0; i < PATH_LEN; i++) {
		char ch = b->path[i];
		if (!ch)
			break;
		if (ch == '/')
			parent = h;
		h ^= (__u8)ch;
		h *= FNV_PRIME;
	}

	__u32 *wid = bpf_map_lookup_elem(&literal_paths, &h);
	if (wid) {
		struct cg_entry e = {.wid = *wid, .kind = CG_GOVERNED};
		bpf_map_update_elem(&cgroups, &id, &e, BPF_NOEXIST);
	} else if (bpf_map_lookup_elem(&watch_parents, &parent)) {
		struct cg_entry e = {.kind = CG_PENDING, .since = bpf_ktime_get_ns()};
		bpf_map_update_elem(&cgroups, &id, &e, BPF_NOEXIST);
	}

	struct mkdir_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_MKDIR_LOST);
		return 0;
	}
	e->type = EV_MKDIR;
	e->cgid = id;
	bpf_probe_read_kernel(e->path, sizeof(e->path), b->path);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("raw_tracepoint/cgroup_rmdir")
int pvz_cgroup_rmdir(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 id = 0;
	if (dfl_cgroup_id((struct cgroup *)ctx->args[0], &id))
		return 0;
	struct cg_entry *e = bpf_map_lookup_elem(&cgroups, &id);
	if (!e || e->kind == CG_EXEMPT)
		return 0;
	bpf_map_delete_elem(&cgroups, &id);
	struct mkdir_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;
	ev->type = EV_RMDIR;
	ev->cgid = id;
	ev->path[0] = 0;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
