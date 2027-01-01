// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"github.com/kironovlaziz-del/provenza/sensor/internal/cgroups"
	"github.com/kironovlaziz-del/provenza/sensor/internal/client"
)

// noPinWarning: shown on the sensor's page while it trusts the server's key.
const noPinWarning = "no policy.pin: commands are verified with the server's command key, " +
	"not an administrator's passkey"

// warnings: the kernel's notes and what weakens this sensor (heartbeat and status).
func (d *Daemon) warnings() []string {
	out := d.kernelNotes()
	if d.signed == nil {
		out = append(out, noPinWarning)
	}
	if w := ptraceWarning(len(d.proxyReports()) > 0); w != "" {
		out = append(out, w)
	}
	d.mu.Lock()
	out = append(out, d.signedNotes...)
	out = append(out, d.protectNotes...)
	out = append(out, d.fileRuleNotes...)
	out = append(out, d.placeNotes...)
	out = append(out, usersOnlyNotes(d.policy)...)
	d.mu.Unlock()
	if d.contain != nil {
		out = append(out, d.contain.notes()...)
	}
	return out
}

func (d *Daemon) heartbeatLoop(ctx context.Context) {
	// Send one immediately so the UI sees us as soon as we are up.
	d.sendHeartbeat(ctx)

	// The interval is read again for every beat: an administrator who
	// changes heartbeat_seconds reaches a running sensor with its next
	// policy, not only after a restart.
	for {
		t := time.NewTimer(d.heartbeatInterval())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			d.sendHeartbeat(ctx)
		}
	}
}

func (d *Daemon) heartbeatInterval() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.policy != nil && d.policy.HeartbeatSeconds > 0 {
		return time.Duration(d.policy.HeartbeatSeconds) * time.Second
	}
	return 30 * time.Second
}

// workloadReports: the policy's version, whether a workload is enforced, and
// for each workload how many cgroups and processes are governed here. The
// cgroup files are read after d.mu is released.
func (d *Daemon) workloadReports() (ver string, enforcing bool, wls []client.WorkloadReport) {
	d.mu.Lock()
	if d.policy == nil {
		d.mu.Unlock()
		return "", false, nil
	}
	ver = d.policy.Version
	of := make(map[uint32]int, len(d.policy.Workloads))
	for _, w := range d.policy.Workloads {
		if w.Mode == "enforce" && !w.Isolated {
			enforcing = true
		}
		of[w.ID] = len(wls)
		wls = append(wls, client.WorkloadReport{ID: w.ID})
	}
	rels := make([][]string, len(wls))
	for id, wid := range d.cgWid {
		i, ok := of[wid]
		if !ok {
			continue
		}
		wls[i].Cgroups++
		if rel, ok := d.cgRel[id]; ok {
			rels[i] = append(rels[i], rel)
		}
	}
	d.mu.Unlock()

	for i := range wls {
		for _, rel := range rels[i] { // a cgroup below another is a governed one of its own
			pids, err := cgroups.Procs(d.cfg.CgroupRoot, rel)
			if err == nil { // gone since, or a threaded one: nothing to count
				wls[i].Processes += len(pids)
			}
		}
	}
	return ver, enforcing, wls
}

func (d *Daemon) sendHeartbeat(ctx context.Context) {
	host, _ := os.Hostname()

	ver, enforcing, wls := d.workloadReports()

	// Attach DNS counters after releasing d.mu: dnsServers.stats takes its
	// own lock, and holding d.mu while acquiring it would fix a lock order
	// (d.mu -> dns.mu) that any future path needing the reverse would turn
	// into a deadlock. Nothing here touches d.mu, so the snapshot is still
	// consistent enough for a heartbeat.
	if stats := d.dns.stats(nil); len(stats) > 0 {
		byWid := make(map[uint32]DNSSection, len(stats))
		for _, s := range stats {
			byWid[s.WorkloadID] = s
		}
		for i := range wls {
			if s, ok := byWid[wls[i].ID]; ok {
				wls[i].DNSPort = s.Port
				wls[i].DNSTotal = s.Total
				wls[i].DNSAllowed = s.Allowed
				wls[i].DNSDenied = s.Denied
			}
		}
	}

	var cfgVer *string
	if ver != "" {
		v := ver
		cfgVer = &v
	}

	warnings := d.warnings()

	aMin, dMin, oMin := d.stats.rates()
	units, unitsKey := d.unitsToSend(time.Now())
	places, placesKey := d.placesToSend(time.Now())
	h := client.Heartbeat{
		Hostname:       host,
		Version:        d.version,
		Kernel:         runtime.GOOS + "/" + runtime.GOARCH,
		ConfigVersion:  cfgVer,
		Enforcing:      enforcing,
		Hooks:          d.kernel.Hooks,
		BPFLSM:         d.bpfLSMState(),
		Workloads:      wls,
		Warnings:       warnings,
		DroppedEvents:  d.kernel.Stat(bpfobj.StatEventsLost) + d.viol.droppedTotal() + d.act.droppedTotal(),
		AllowedTotal:   d.kernel.Stat(bpfobj.StatAllowed),
		DeniedTotal:    d.kernel.Stat(bpfobj.StatDenied),
		ObservedTotal:  d.kernel.Stat(bpfobj.StatObserved),
		AllowedPerMin:  aMin,
		DeniedPerMin:   dMin,
		ObservedPerMin: oMin,
		SignedPolicy:   d.signedReport(),
		ProxyRuns:      d.proxyReports(),
		Units:          units,
		Places:         places,
	}
	resp, err := d.client.Heartbeat(ctx, h)
	if err != nil {
		slog.Warn("heartbeat", "err", err)
		return
	}
	d.unitsDelivered(unitsKey, time.Now())
	d.placesDelivered(placesKey, time.Now())
	if len(resp.Commands) > 0 {
		d.handleCommands(ctx, resp.Commands)
	}
}
