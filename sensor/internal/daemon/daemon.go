// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

// Package daemon runs the egress sensor: it keeps the kernel program in
// step with the policy Provenza serves, governs cgroups, serves DNS for
// workloads, and reports violations.
package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
	"github.com/kironovlaziz-del/provenza/sensor/internal/config"
	"github.com/kironovlaziz-del/provenza/sensor/internal/kern"
	"golang.org/x/sys/unix"
)

// Daemon is the running sensor.
type Daemon struct {
	version string
	cfgPath string
	cfg     config.Settings
	client  *client.Client
	kernel  *kern.Kernel

	mu       sync.Mutex
	policy   *config.Policy
	patterns []pattern
	wls      map[uint32]*wlState
	cgWid    map[uint64]uint32
	cgRel    map[uint64]string // governed cgroups' paths under cgroup_root
	uidSet   map[uint32]bool

	// what becomes of the workloads' processes (contain.go)
	contain *containment
	// the sensor's own key, and the stops it acknowledged (stopack.go); nil: none
	acks *stopAcker
	// a refresh of the protected places and working directories (protect.go)
	protectKick chan struct{}
	// file events: the agents' mount tables, what went out lately (rules.go)
	mounts  mountTables
	reports seenReports

	// startTime and lastPolicyAt are only read by snapshot; both are set
	// under mu or before any goroutine starts.
	startTime    time.Time
	lastPolicyAt time.Time

	rb     *ringbuf.Reader
	dns    *dnsServers
	names  *nameCache // the names behind the addresses (names.go)
	viol   *violationBuffer
	act    *activityBuffer
	stats  *statsRing
	run    *runServer
	status *statusServer

	// the host's services and containers (units.go), and the last list delivered
	units       []client.HostUnit
	unitsSent   string
	unitsSentAt time.Time

	// the organization's own places on this host, and when they were last sent
	places       []client.PlaceReport
	placesSent   string
	placesSentAt time.Time
	watched      watchedPlaces

	// ktimeOffset converts a kernel monotonic timestamp (what
	// bpf_ktime_get_ns returns) to wall-clock. Computed once at startup
	// from CLOCK_MONOTONIC and time.Now(); drift over a typical uptime
	// is in the microsecond range. Valid=false means we could not read
	// the clock, and every event timestamp falls back to nil (backend
	// uses now()).
	ktimeOffset      time.Duration
	ktimeOffsetValid bool

	// Loaded at start from the files enroll wrote. A nil signingKey or a
	// zero sensorID only disables command handling; policy enforcement
	// continues.
	signingKey ed25519.PublicKey
	sensorID   int

	// During a rotation grace period, the previous key still verifies.
	// previousValidUntil bounds it; a zero time means unbounded.
	previousSigningKey ed25519.PublicKey
	previousValidUntil time.Time

	// The signed policy this sensor follows itself (nil: no policy.pin) and
	// the administrators' commands it carried out (signed.go).
	signed *signedPolicy
	seen   *seenCommands
	ks     *sensorKill // the local kill switch (killswitch.go); nil without a pin
	// under mu: the policy as the server sent it (d.policy is what is
	// enforced: it held to the signed release) and what that left out
	serverPolicy *config.Policy
	signedNotes  []string
	// under mu: protected places and allowed paths that could not be looked
	// up (protect.go, rules.go, hostpath.go)
	protectNotes  []string
	fileRuleNotes []string
	placeNotes    []string

	// when each agent run cgroup was made, under mu (runs.go)
	runsMade map[string]time.Time

	// Egress proxy run cgroups by cgroup id, under mu (proxyrun.go).
	proxies   map[uint64]*proxyRun
	proxyKick chan struct{}
	exes      *exeHashes

	// where cgroup_root sits in its hierarchy (cgroups.Under): "" normally
	cgUnder string

	// tests: the clock (nil: time.Now) and what runs a verified signed command (nil: execute)
	clock    func() time.Time
	executor func(context.Context, client.Command) error
	// tests: systemctl (nil: the real one) and prepare-bpf-lsm's files ("": the real ones, bpflsm.go)
	runSystemctl func(context.Context, ...string) ([]byte, error)
	bpfLSMDropIn string
	bpfLSMResult string
}

// wlState holds the per-workload data the daemon needs at runtime.
type wlState struct {
	cfg      config.Workload
	dnsPort  uint16
	dnsNames map[string]bool // names this workload may resolve (lowercase)
	dnsSfx   []string        // wildcard suffixes, with leading "."
}

// New builds the daemon. It loads the BPF object but does not attach it.
func New(cfgPath, version string) (*Daemon, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}

	cl, err := client.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("client: %w", err)
	}

	k, err := kern.Load(kern.Options{
		AttachCgroup: cfg.AttachCgroup,
		PinDir:       cfg.PinDir,
		RingBytes:    cfg.RingBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("kernel: %w", err)
	}

	d := &Daemon{
		version:   version,
		cfgPath:   cfgPath,
		cfg:       cfg,
		client:    cl,
		kernel:    k,
		wls:       map[uint32]*wlState{},
		cgWid:     map[uint64]uint32{},
		cgRel:     map[uint64]string{},
		uidSet:    map[uint32]bool{},
		viol:      newViolationBuffer(cl),
		act:       newActivityBuffer(cl),
		stats:     newStatsRing(),
		names:     newNameCache(),
		startTime: time.Now(),
		signed:    newSignedPolicy(cfg.Policy.Pin, cfg.StateDir),
		seen:      newSeenCommands(cfg.StateDir),
		proxies:   map[uint64]*proxyRun{},
		proxyKick: make(chan struct{}, 1),
		exes:      newExeHashes(),
		cgUnder:   cgroups.Under(cfg.CgroupRoot),
	}
	d.contain = newContainment(cfg.CgroupRoot, cfg.StateDir, cl)
	if a, err := newStopAcker(cfg.StateDir); err != nil {
		slog.Warn("no key of its own: this sensor cannot acknowledge stops", "err", err)
	} else {
		d.acks = a
		d.contain.after = a.nudge
	}
	d.protectKick = make(chan struct{}, 1)
	if d.signed != nil {
		if err := d.signed.load(); err != nil {
			return nil, fmt.Errorf("signed policy: %w", err)
		}
		d.ks = newSensorKill(cfg.StateDir)
	} else {
		slog.Warn("no policy.pin: commands are verified with the server's command key, " +
			"not an administrator's passkey (docs/pvp/edge.md, section 5)")
	}
	d.dns = newDNSServers(d)

	// Command signing key and sensor id, both optional. Missing files are
	// not fatal: an old install that was never re-enrolled can still
	// enforce policy, it just cannot be commanded remotely.
	if key, err := loadSigningKey(cfg.SigningPublicKeyFile); err != nil {
		slog.Warn("no command signing key; commands will be refused", "err", err)
	} else {
		d.signingKey = key
	}
	if prev, err := loadPreviousSigningKey(cfg.SigningPublicKeyFile); err == nil {
		d.previousSigningKey = prev
	}
	if until, err := loadPreviousValidUntil(cfg.SigningPublicKeyFile); err == nil {
		d.previousValidUntil = until
	}
	if id, err := loadSensorID(cfg.SensorIDFile); err != nil {
		slog.Warn("no sensor id; commands will be refused", "err", err)
	} else {
		d.sensorID = id
	}

	// Capture the wall<->monotonic offset once. unix.ClockGettime is a
	// cheap syscall; the only reason to catch its error is to keep the
	// daemon running even when the clock source is unavailable.
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		slog.Warn("clock_gettime monotonic", "err", err)
	} else {
		d.ktimeOffset = time.Duration(time.Now().UnixNano() - mono.Nano())
		d.ktimeOffsetValid = true
	}

	return d, nil
}

// Run drives the daemon until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	defer d.kernel.Close()

	// Load the last policy from disk so we can already govern after a restart
	// even if Provenza is unreachable. Then try to get the current one.
	if p, err := client.LoadPolicy(d.cfg.StateDir); err != nil {
		slog.Warn("no cached policy", "err", err)
	} else if err := d.applyPolicy(ctx, p); err != nil {
		slog.Error("apply cached policy", "err", err)
	}
	d.refreshSigned(ctx)
	if err := d.refreshPolicy(ctx); err != nil {
		slog.Warn("initial policy fetch failed", "err", err)
	}
	d.checkKillSwitch(ctx) // offline for too long before this start: isolated at once
	d.mu.Lock()
	none := d.policy == nil
	d.mu.Unlock()
	if none {
		// no policy yet: a verified egress proxy can still get out
		if err := d.kernel.ApplyPolicy([]kern.Workload{proxyWorkload()}); err != nil {
			slog.Warn("apply proxy workload", "err", err)
		}
	}

	if err := d.kernel.Attach(kern.Options{
		AttachCgroup: d.cfg.AttachCgroup,
		PinDir:       d.cfg.PinDir,
		RingBytes:    d.cfg.RingBytes,
	}); err != nil {
		return fmt.Errorf("attach: %w", err)
	}

	// The status socket is read-only; start it only after attach, so a
	// client that asks before enforcement is up sees a coherent state.
	if err := d.startStatusServer(); err != nil {
		slog.Warn("status socket", "err", err)
	}

	rb, err := d.kernel.Reader()
	if err != nil {
		return fmt.Errorf("ringbuf: %w", err)
	}
	d.rb = rb

	var wg sync.WaitGroup
	start := func(fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn(ctx)
		}()
	}

	if err := d.startRunServer(); err != nil {
		slog.Warn("run socket", "err", err)
	}

	start(d.policyLoop)
	start(d.heartbeatLoop)
	start(d.ringbufLoop)
	start(d.cgroupWalkLoop)
	start(d.viol.run)
	start(d.act.run)
	start(d.statsLoop)
	start(d.proxyLoop)
	start(d.killLoop)
	start(d.containLoop)
	start(d.ackLoop)
	start(d.protectLoop)
	start(d.contain.events.run)
	d.dns.start(ctx, &wg)

	<-ctx.Done()
	slog.Info("shutting down")
	if d.run != nil {
		d.run.close()
	}
	if d.status != nil {
		d.status.close()
	}
	d.dns.stop()
	if d.rb != nil {
		_ = d.rb.Close()
	}
	d.viol.flush(context.Background())
	d.act.flush(context.Background())
	d.contain.events.flush(context.Background())
	wg.Wait()
	return nil
}

// policyLoop keeps the policy current. A control plane that holds the
// request open (long poll) answers the moment the policy changes, so a kill
// switch, a quarantine or a stopped agent reaches the sensor within about a
// second; with one that does not, the sensor asks every refresh_seconds.
// The signed release is checked every refresh_seconds either way.
func (d *Daemon) policyLoop(ctx context.Context) {
	held := false
	lastSigned := time.Now() // Run checked it just before
	for {
		if !held {
			select {
			case <-ctx.Done():
				return
			case <-time.After(d.refreshInterval()):
			}
		}
		if time.Since(lastSigned) >= d.refreshInterval() {
			d.refreshSigned(ctx)
			lastSigned = time.Now()
		}
		start := time.Now()
		var err error
		held, err = d.refreshPolicyWait(ctx, true)
		if err != nil {
			held = false
			if errors.Is(err, client.ErrUnauthorized) {
				slog.Error("policy: sensor key rejected, keeping current policy")
			} else if ctx.Err() == nil {
				slog.Warn("policy refresh", "err", err)
			}
			continue
		}
		// an answer at once (a change, or a server that does not hold the
		// request after all): never more than one request a second
		if held {
			if rest := time.Second - time.Since(start); rest > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(rest):
				}
			}
		}
	}
}

// refreshInterval returns the current refresh interval in seconds.
func (d *Daemon) refreshInterval() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.policy != nil && d.policy.RefreshSeconds > 0 {
		return time.Duration(d.policy.RefreshSeconds) * time.Second
	}
	return 30 * time.Second
}

// refreshPolicy fetches the policy and applies it when it changed.
func (d *Daemon) refreshPolicy(ctx context.Context) error {
	_, err := d.refreshPolicyWait(ctx, false)
	return err
}

// refreshPolicyWait fetches the policy (wait: as a long poll, see
// policyLoop) and applies it when it changed; held: the server held it.
func (d *Daemon) refreshPolicyWait(ctx context.Context, wait bool) (bool, error) {
	d.mu.Lock()
	version := ""
	if d.policy != nil {
		version = d.policy.Version
	}
	d.mu.Unlock()

	p, held, err := d.client.Policy(ctx, version, wait)
	if err != nil {
		return false, err
	}
	if p == nil {
		return held, nil // 304: current version is still in force
	}
	return held, d.applyPolicy(ctx, p)
}
