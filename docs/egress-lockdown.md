# Locking agents down: one way out

Provenza decides what an agent may do. But the agent only meets those
decisions when it uses Provenza: an SDK call, a gateway, the egress proxy. An
agent that calls an API directly, with its own key, never asks and is never
refused. Every control is then cooperative.

The fix is in the network, not in Provenza. Give the agent's host **one way
out: the Provenza egress proxy**. The proxy:

- checks and records every call to an external API (`proxy/README.md`);
- relays the agent's calls to Provenza itself (`relay_provenza`).

So the agent needs no other destination: not the internet, not Provenza, and
no DNS for outside names.

```
agent ──► provenza-proxy:8443 ──► /<route>/...      checked, credential injected, recorded
                              └─► /_provenza/api/v1/...   relayed to Provenza unchanged
          (nothing else is reachable)
```

## 1. Generate the rules

Go to **Gateways → External APIs → Lock agents down**, or call
`POST /api/v1/egress-lockdown/render`. Pick where the agent runs:

| | What you get |
|---|---|
| **Kubernetes** | The proxy in its own namespace, plus two NetworkPolicies: agent pods may reach only the proxy and the cluster DNS, and only those pods may reach the proxy. The proxy is not a sidecar: a sidecar shares the pod's network, so the agent could use the proxy's way out. NetworkPolicy needs a CNI that enforces it, such as Calico or Cilium. |
| **Docker compose** | The agent on an `internal: true` network, which has no route out. The proxy is on that network and on one with a way out. |
| **Host / VM (nftables)** | Connections opened by the agent's Unix user may go only to the proxy's IP and port. The proxy runs as another user. DNS is blocked too: the proxy is addressed by IP. |

Then point the agent at the proxy:

```sh
PROVENZA_URL=http://provenza-proxy:8443/_provenza          # the SDKs talk to Provenza through the relay
STRIPE_BASE_URL=http://provenza-proxy:8443/stripe          # one per egress route
```

The proxy's configuration must have `"relay_provenza": true`. The generated
`proxy.json` has it.

## 2. Verify

The agent's host runs an **egress self-check**:

```python
agent.egress_selfcheck()            # Python;  egressSelfcheck() in JS, EgressSelfcheck() in Go
# {"verdict": "confined", ...}
```

Provenza names a few targets on the internet and a beacon URL on itself. The
host tries each target directly and fetches the beacon, then reports what it
reached, signed with the agent's key. The verdict is:

- `open` if any target was reached, or if Provenza saw the beacon being
  fetched. Provenza sees the beacon itself, whatever the report says, even
  after the report. An `egress_unconfined` incident is raised.
- `confined` otherwise.

**Agent identity** shows each agent's latest verdict. Turn on **Require
confined egress** there to make it a condition: an agent then acts only while
its latest check is `confined` and recent (24 hours by default). Otherwise
it gets `agent.egress_unchecked`, `agent.egress_unconfined` or
`agent.egress_check_stale`. Run the check at start-up and then periodically,
for example every few hours.

An agent connected with **AI agents → Connect an agent** needs none of this
by hand: `provenza-proxy connect` runs the check once the client is connected
and prints the verdict, and agent mode runs it again when it starts and once a
day (`provenza-proxy egress-check` runs it on demand: exit 0 confined, 3 open).
**Settings → Protection coverage** shows the result for every agent. On a
developer's laptop the answer is usually `open`: the laptop reaches the
internet directly, so Provenza sees only what the client sends through it.

### What the check proves, and what it does not

It catches a host whose lockdown is missing or broken, which is the common
case. It cannot catch an agent that cheats on purpose: such an agent can skip
the beacon and report that it reached nothing. Only the network rule itself
stops that agent. The check tells you the rule is in place. The rule is the
control.

### The beacon

The beacon is served at `/egress-beacon/<token>`, outside `/api/v1`. The
proxy's relay passes only `/api/v1`, so it cannot carry the beacon. Your
reverse proxy must send `/egress-beacon/` to the backend. The bundled Caddy
configuration does. With nginx:

```nginx
location /egress-beacon/ {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

If your agents may reach Provenza directly instead of through the relay,
give the beacon a name of its own that points at the same server. Set it in
`EGRESS_BEACON_BASE_URL`, for example `https://egress-check.example.com`,
and keep that name off the agents' allowlist. Otherwise a host that may reach
Provenza and nothing else would look open.

| Setting | Default | |
|---|---|---|
| `EGRESS_PROBE_TARGETS` | `api.openai.com:443,1.1.1.1:443` | what a confined host must fail to reach |
| `EGRESS_BEACON_BASE_URL` | `PUBLIC_BASE_URL` | where the beacon is |

## The agent's network

The egress sensor gives the same control from inside the host's kernel,
for one agent at a time, without rules written by hand. **Every agent has
a workload of its own from the moment it is made**, named `agent-<id>`:

| | |
|---|---|
| Mode | **observe**: every connection is recorded, nothing is blocked |
| DNS | `any`: every name resolves, through the sensor, which learns the name behind each address |
| Allowed | nothing yet |
| cgroup patterns | none: it governs only what is started for the agent |

It governs nothing until it knows which processes are the agent, on a
Linux host with the Provenza sensor (the Provenza server has one by
default). On the agent's page (**AI agents → the agent → Access → Network**,
administrators), **Attach to a service or container…** lists what each
sensor found on its host - its systemd services (Quadlet containers
included) and its Docker and rootful Podman containers - and one click
attaches the agent to what it runs as: that cgroup becomes the workload's,
nothing on the host is changed, and the agent need not be restarted. A
service stays attached across restarts of the service and the host; a
container until it is recreated (a new container has a new id), so attach
the systemd service that runs a container you recreate. One workload
governs a cgroup: a service another workload governs is shown as such.
Provenza's own services and containers (`provenza-*`, the sensor's
`provenzasensor*`) and the host's system services (`systemd-*`, SSH, D-Bus,
polkit, cron, logging, time, storage, the container runtimes, the network,
the hypervisor's and the cloud's guest agents, package updates, the
firewall) are neither offered nor attached (`agent_network.unit_reserved`): enforcing on
them would cut the network of Provenza itself or of the host.

The sensor sends that list with its heartbeat when it changes: the unit
or container name and its cgroup path, nothing from inside the processes.
Login sessions and rootless containers are not listed.

An agent started by hand can go through the sensor instead:

```sh
provenza-sensor --agent <id> run -- <the agent's command>
```

as root or as a member of the sensor's group (`provenza`).

From then on every connection the agent opens is recorded. Its page shows
the hosts that run it and where it went: the names it resolved, or the
bare address of what it reached without asking the sensor's DNS.

When the list looks right, **Allow the checked and enforce** makes it the
agent's allow list and switches the workload to **enforce**: from then on
the kernel refuses everything else, on every host that runs the agent under
the sensor, within seconds. Names in the list resolve through the sensor,
and no other name does (`dns: listed`). The workload stays editable on the
Runtime page like any other.

Observe by default, enforce by a person's decision: a new agent is never
blocked by a list nobody wrote. An agent made before this was done by
default gets the same workload with **Observe its network** on its page.
So does a new agent of an organization that already has 1000 workloads:
every workload goes to every sensor, and a sensor holds about 4096, so
Provenza stops making them on its own there and leaves the room to people.

An agent that runs where there is no sensor - a developer's laptop with
Claude Code or Cursor, say - is not contained by this: only its calls
through Provenza (MCP tools, the LLM gateway) are governed. Its page says
so.

## The organization's own places

Every organization has files no agent should reach, under names only it knows.
A [module](modules.md) can name them, per workload, beside the built-in places
above. A governed process may then neither open nor change them, nor anything
under them, whatever its workload's mode and whatever user it runs as - or,
to begin with, is only observed doing so:

| | Refused | Then |
|---|---|---|
| **observed path** | no | an observed `protected_path` event that names the path, at most one a minute per path; no incident |
| **protected path** | `EPERM` | a `protected_path` event and a high incident, at most one a minute per path; the agent goes on |
| **trap** - a path nothing the agent does leads to | `EPERM` | a `trap` event, a critical incident, and the agent is quarantined at once, like for a built-in place |

The built-in places stay as they are: a module only adds.

- Paths are absolute, as the agent sees them, and hold on the host and inside
  a workload's containers. The kernel matches the file itself, so no symbolic
  link, hard link or bind mount leads around them. A path that is not there
  yet is protected by its name: making it is refused.
- A container's own files (not the host's) are looked up when it runs: a
  container that just started is held to such a path within 5 seconds.
- Listing a directory opens it; looking at a file's name, size or times
  (`stat`) does not. A search through a whole tree (`find`, `grep -r`) opens
  every directory on its way, so put a trap where no honest search goes.
- With a [signed policy](pvp/edge.md) the places are part of the release: a new
  one holds at once, and one taken away, or an agent let in, only from the
  next signed release. The same goes for its mode: the server alone can make
  it stricter, not looser.
- It needs a sensor that lists `protected_paths` among its hooks, on a host
  with BPF LSM. Where it cannot hold them the sensor says so among its
  warnings (Runtime page). An older sensor does not know them and says nothing.
- Each sensor says what became of every place on its host: `held` (found, in
  force), `waiting` (not there yet, its directory is: making it is caught),
  `absent` (nor is its directory: in force within 5 seconds of appearing),
  `failed` (could not be looked up, **not** in force), `unsupported` (this
  host cannot hold anyone to it). A path that is `absent` everywhere may be a
  typing error.

## The agent's files and programs

The network is one way an agent acts; the host is the other. An agent with
tools of its own - Claude Code's Bash, Cursor's terminal - changes files and
runs programs directly, not through Provenza's gateway. So, like its
network, every agent has its own file and program rules, in two parts:

| | Observe (from the start) | Enforce |
|---|---|---|
| **What it changes** | every directory where it makes, changes, renames or removes a file outside the ones it may change is listed on its page | the kernel refuses any change outside them (`EPERM`) |
| **What it runs** | every program it runs that is not on its list is listed | the kernel refuses any other program (`EPERM`) |

On the agent's page, under **Access → Files and programs**, an administrator checks
what it needs - everything listed is checked at first - and clicks **Allow
and enforce**, for each part on its own. Once enforced, what it was refused
shows there too, unchecked, to be allowed with a click; **Back to observe**
refuses nothing again and keeps the list. On the Runtime page any workload
has them too (`files_mode`, `exec_mode`, `write_allow`, `exec_allow`;
`off` for a workload no agent is linked to).

What is listed is meant to be worth allowing: a change in the agent's
working directory is listed as the working directory; one in `/tmp`,
`/var/tmp`, `/dev/shm` or `/run/user/<uid>` as that directory; anything
else as its directory, at most four levels deep (`/home/agent/.cache/pip`).
An allowed directory covers everything under it on its own file system.
Programs are listed by their path. The same entry is reported at most once
a minute, with a count.

- Only real files count: not `/proc`, `/sys`, cgroupfs or bpffs, and not
  a device, a pipe or a socket opened for writing (`/dev/null`, a terminal).
- Paths are as the agent sees them - a container's own (`/app`) for an
  agent in a container: the sensor looks them up from the host's root and
  from inside each other mount namespace the agent's processes run in,
  every five seconds. An allowed path found in none of them allows nothing
  (under enforce the agent is refused there), and the Runtime page says so
  among the sensor's warnings - a typo, or a directory not made yet.
- A program is allowed by its file and by its name in its directory, so an
  update of `/usr/bin/git` keeps its place. A script needs its interpreter
  allowed too (`/usr/bin/bash`), and a dynamically linked program the
  system's loader (`/lib64/ld-linux-x86-64.so.2`): both are listed in
  observe mode. Allowing an interpreter (`python3`, `sh`) allows whatever it
  runs - the list limits which programs start, not what they do.
- A path deeper than the sensor can name is shown as `…/the/end` and cannot
  be allowed from the list.
- A refusal is a `blocked` sensor event (`kind`: `write`, `exec`) and a high
  incident on the agent; it does not quarantine it - that is for attempts to
  get away from the sensor.
- A sensor that follows the signed policy holds the server to the signed
  rules: the stricter mode, and under a signed enforce only paths within the
  signed lists.

## Stopping an agent's processes

Cutting the network does not stop a program that is already at work on the
host: a `rm -rf` started a moment before the kill switch finishes. So when an
agent stops, the sensor stops its processes too - in the cgroups its workload
governs (the service or container it is attached to, or what
`provenza-sensor run` started):

| The agent | Its processes |
|---|---|
| **quarantined** ([automatic containment](containment.md)), or suspended by hand | **frozen** (`cgroup.freeze`): every process stops where it is and waits. A quarantine may be a false alarm, and nothing is lost. |
| stopped by a [kill switch](kill-switch.md) (the agent, its team, every agent), or retired | **frozen, then killed** (`cgroup.kill`). The cgroup stays frozen: a service manager that starts the agent again (`Restart=always`, a container's restart policy) starts it frozen. |
| every agent while the organization's AI traffic is stopped (`org_traffic`) | frozen, then killed (a workload no agent is linked to - a service you govern yourself - loses its network only) |
| **active** again (the stop lifted, the quarantine released) | thawed: it goes on, or the service manager starts it afresh |

The network is cut at the same moment, as before. The sensors hear of it
within about a second: a sensor holds its policy request open, and Provenza
answers it as soon as the policy changes (`GET /egress-sensor/config?wait=15`,
a long poll), instead of at the sensor's next poll.

The sensor stops only the agent's own cgroups, and refuses - whatever a
policy says - a slice (it holds other services), the cgroup root, the host's
init, a cgroup that holds the sensor itself, people's login sessions,
Provenza's own services and containers and the host's core services (the
same list as above). It thaws only what it froze itself, and remembers it
across a restart (`contain.json` in its state directory), so a restart
neither thaws an agent nor kills it twice.

Every freeze, kill and thaw is in the organization's audit log (entity
`egress_workload`; actions `processes_frozen`, `processes_killed`,
`processes_thawed`, with the host, the cgroup and how many processes) -
for a cgroup with processes in it: one with none is frozen all the same, so
whatever comes into it stays stopped, and recorded only once a process is
found there. A cgroup that `provenza-sensor run` made is removed once its
command and everything it started have exited (within about 30 seconds,
not in its first minute), so ended runs do not pile up. A
stop the sensor would not or could not carry out - a reserved cgroup, a
kernel without `cgroup.kill` (Linux 5.14 or later; the processes then stay
frozen) - is `processes_not_stopped` there and a high
`agent_processes_not_stopped` incident on the agent, and the sensor's
heartbeat says it on the Runtime page. `provenza-sensor status` shows each
workload's `processes=` and `stopped=`.

For a kill-switch stop the sensor also says what it did, signed with a key of
its own (`sensor-ed25519.key` in its state directory, made on first start,
never sent anywhere; its public half is registered once and listed in the
signed policy): each covered workload it governs, its network cut and its
processes killed, frozen or not stopped. The stop's receipt carries that
statement ([kill-switch.md](kill-switch.md#the-stop-receipt)).

What this does not stop:

- what the agent asked another program to do: a `DROP DATABASE` run by
  Postgres, a job queued in a service of its own. Stopping those is the work
  of the checks before the call - argument rules, approvals, the network;
- a workload governed by user (`run_as_users`) rather than by cgroup: its
  processes have no cgroup of their own to stop. Only its network is cut, and
  the heartbeat says so. Run such an agent as a service, a container or with
  `provenza-sensor run`;
- the local kill switch (Provenza unreachable for too long,
  [PVP edge, section 6](pvp/edge.md#6-when-the-server-is-unreachable)) cuts
  the network only: an outage of the server is no reason to throw away the
  agents' work. What Provenza last said about processes stays as it was.

## An agent cannot leave its cgroup

A process governed by the sensor - in every mode, and whatever user it runs
as, root too - cannot get away from what governs it. Where the kernel runs
BPF LSM ([Prepare BPF LSM](sensor-commands.md#prepare-bpf-lsm)), the kernel
refuses it:

| It tries | Refused (`EPERM`) | Event `kind` |
|---|---|---|
| to move itself or a child to another cgroup (`cgroup.procs`, `clone3` into a cgroup), make one, or thaw itself | any write to cgroupfs | `cgroup_write` |
| to remove the sensor's pinned hooks | any write to bpffs | `bpffs_write` |
| to detach or rewrite the sensor's programs and maps | the `bpf()` system call | `bpf` |
| to stop or trace the sensor | signals, `ptrace` and `/proc` access aimed at the sensor's process | `signal_sensor`, `trace_sensor` |
| to load a kernel module, a kexec image or an IMA policy | the kernel refuses the load | `kernel_load` |

Observe mode observes what the agent does; an attempt to switch the sensor
off is refused there too. Each attempt is a `blocked` sensor event, a
**critical** incident on the agent, and the agent is **quarantined** at once
([automatic containment](containment.md); its processes are frozen). The
heartbeat's hooks list shows them
(`lsm_inode_permission`, `lsm_bpf`, `lsm_task_kill`,
`lsm_ptrace_access_check`, `lsm_kernel_read_file`, `lsm_kernel_load_data`);
a kernel without BPF LSM has none of them, and the Runtime page says so.

These close the kernel's own ways out. The places below close the host's.

## What a governed process may not touch

A program does not need a way out of its cgroup if it can ask the host to
start one for it, or write where the host will start it later. So whatever
its workload's mode, and whatever user it runs as, a governed process may
not:

| | |
|---|---|
| **change** Provenza's files on the host, nor **read** its keys and configuration | `/etc/provenza*`, `/var/lib/provenza*`, `/run/provenza*`, `/opt/provenza` (read and write); the `provenza-*` programs in `/usr/local/bin` (write) |
| **change** the host's ways to persist | cron (`/etc/crontab`, `/etc/cron.*`, `/var/spool/cron`), systemd units (`/etc/systemd`, `/lib/systemd/system`, `/run/systemd/system`, Quadlet's `/etc/containers/systemd`, and in every home `.config/systemd` and `.config/autostart`), `/etc/init.d`, `/etc/rc.local`, the system's shell start-up files (`/etc/profile*`, `/etc/bash.bashrc`, `/etc/environment`), apt's hooks, udev rules |
| **change** the host's ways to escalate | `/etc/sudoers*`, PAM (`/etc/pam.d`, `/etc/security`), polkit, D-Bus policy, `/etc/passwd`, `/etc/group`, `/etc/hosts`, SSH's configuration, the loader (`/etc/ld.so.preload`, `/etc/ld.so.conf*`), the boot (`/boot`, GRUB's defaults), kernel modules' and sysctl configuration, Docker's and Podman's configuration |
| **read** (or change) secrets | `/etc/shadow`, `/etc/gshadow`, `~/.ssh` and `~/.aws` in every home (root's too); and a file named `.env` anywhere but in the agent's working directory - unless it is the process's own (it owns the file and does not run as root) |
| **connect** to the host's control sockets | Docker, Podman, containerd, systemd's private socket, the sensor's run socket; and, for a process that runs as root, the D-Bus system bus (`systemd-run`) - an ordinary user's D-Bus calls are already held by polkit |
| **mount**, move a mount or unmount | anything |

"Change" is everything that writes: opening for writing, making, removing,
renaming, linking, truncating, `chmod`, `chown`. A directory covers
everything under it; a file is covered by its name in its directory too, so
replacing it or making one that is not there yet is refused as well. The
sensor names them to the kernel by inode, so no symlink, hard link or bind
mount leads around them, and it reads the list of homes from `/etc/passwd`
(root and people, uid 1000 and up) every 30 seconds. It looks every path up
as the host sees it (PID 1's root), not in its own service's view, and may
search every directory to find it (`CAP_DAC_READ_SEARCH`: it turns a path
into an inode and reads no file there). A place it still cannot look up for
another reason than not being there is not skipped silently: the sensor logs
it, and the Runtime page shows it among the sensor's warnings. The agent's working
directory is where its processes run (each process's current directory, a
container's as the container sees it; `/` names none).

Each attempt is refused (`EPERM`), a `blocked` sensor event with the path
(`kind`: `file_write`, `secret_read`, `control_socket`, `mount`), a critical
incident, and the agent is quarantined at once - its processes frozen - as
for an attempt to switch the sensor off. With automatic containment off for
the organization, the incident stays and nothing is quarantined.

What it means for an agent:

- an agent that needs SSH (`git push` over SSH) cannot read a key in
  `~/.ssh`, nor the AWS CLI its credentials in `~/.aws`: give it a route
  through the egress proxy instead, where the proxy holds the credential and
  the agent never sees it;
- a person's own `.bashrc` and `.profile` are not protected: installers
  (nvm, rustup, conda) write them;
- an agent that loads a `.env` at start-up loads its own: the one in its
  working directory, or one it owns while not running as root;
- an agent that runs as root keeps root's other powers - what it can do
  to files outside these places is for the agent's own file and program
  rules ([The agent's files and programs](#the-agents-files-and-programs)).

The heartbeat lists the hooks (`lsm_file_open`, `lsm_inode_create`,
`lsm_inode_mkdir`, `lsm_inode_mknod`, `lsm_inode_symlink`,
`lsm_inode_unlink`, `lsm_inode_rmdir`, `lsm_inode_rename`, `lsm_inode_link`,
`lsm_path_truncate`, `lsm_path_chmod`, `lsm_path_chown`,
`lsm_unix_stream_connect`, `lsm_unix_may_send`, `lsm_sb_mount`,
`lsm_move_mount`, `lsm_sb_umount`); a kernel without BPF LSM has none, and
the Runtime page says which are missing. Not covered: extended attributes
(a file capability set on a program), and a file system whose files the
kernel names by another device than `stat` does (btrfs subvolumes).
