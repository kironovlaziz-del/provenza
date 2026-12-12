// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza - https://github.com/kironovlaziz-del/provenza

package daemon

// Looking paths up for the kernel (protect.go, rules.go).
//
// The service runs in a mount namespace of its own: systemd's sandboxing
// gives it a /tmp of its own (PrivateTmp) and, under ProtectHome=true, an
// empty /home and /root. A path looked up there is not always the file the
// agents reach - a protected ~/.ssh resolved to nothing, an allowed /tmp
// directory to the sensor's own /tmp. So the host's paths are looked up from
// PID 1's root, the host's own view, and a container's from one of its
// processes' roots; either way inside that root (openat2 RESOLVE_IN_ROOT),
// so an absolute symbolic link stays in it too.
//
// A path that cannot be looked up for another reason than not being there -
// most often a directory the sensor may not search - is not left out
// silently: it is reported (the heartbeat's warnings, the Runtime page).

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kironovlaziz-del/provenza/sensor/internal/bpfobj"
	"golang.org/x/sys/unix"
)

// hostRootPath: the host's files as PID 1 sees them (tests: a directory).
var hostRootPath = "/proc/1/root"

// notesShown: paths named in one warning, at most.
const notesShown = 5

// hostRoot: where the host's paths are looked up, and a note when that is
// only the sensor's own view while it differs from the host's.
func hostRoot() (string, string) {
	_, err := os.Stat(hostRootPath + "/")
	if err == nil {
		return hostRootPath, ""
	}
	self, _, e1 := statKey("/proc/self/ns/mnt")
	host, _, e2 := statKey("/proc/1/ns/mnt")
	if e1 == nil && e2 == nil && self != host {
		return "/", fmt.Sprintf("the host's files cannot be looked up through %s (%s): "+
			"paths are looked up in the sensor's own view, where /tmp and the homes may differ from the agents'",
			hostRootPath, errText(err))
	}
	return "/", ""
}

// lookupRoot: paths looked up inside one root.
type lookupRoot struct {
	dir string // "" or "/": the sensor's own view
	fd  int    // the root, opened; -1 for the sensor's own view
	err error  // the root could not be opened
}

func openRoot(dir string) *lookupRoot {
	r := &lookupRoot{dir: dir, fd: -1}
	if dir == "" || dir == "/" {
		return r
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		r.err = err
		return r
	}
	r.fd = fd
	return r
}

func (r *lookupRoot) close() {
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
}

// stat: the kernel's key of the absolute path p, as seen inside the root.
func (r *lookupRoot) stat(p string) (bpfobj.InodeKey, error) {
	if r.err != nil {
		return bpfobj.InodeKey{}, r.err
	}
	if r.fd < 0 {
		k, _, err := statKey(filepath.Join("/", p))
		return k, err
	}
	fd, err := unix.Openat2(r.fd, p, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOSYS) { // no openat2: a plain lookup under the root
		k, _, err := statKey(filepath.Join(r.dir, p))
		return k, err
	}
	if err != nil {
		return bpfobj.InodeKey{}, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return bpfobj.InodeKey{}, err
	}
	return bpfobj.InodeKey{Dev: unix.Major(st.Dev)<<20 | unix.Minor(st.Dev), Ino: st.Ino}, nil
}

// notThere: the path (or a directory on its way) does not exist - nothing to
// report for a place that is protected by its name until it is made.
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}

// errText: why a path could not be looked up, in a few words.
func errText(err error) string {
	var errno unix.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not found"
	case errors.Is(err, fs.ErrPermission):
		return "no access"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return err.Error()
}

// missedPaths: "path (why)" for each path, sorted, without repeats.
type missedPaths map[string]string

func (m missedPaths) add(p string, err error) {
	if _, ok := m[p]; !ok {
		m[p] = errText(err)
	}
}

func (m missedPaths) list() string {
	paths := make([]string, 0, len(m))
	for p := range m {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []string
	for i, p := range paths {
		if i == notesShown {
			out = append(out, fmt.Sprintf("and %d more", len(paths)-notesShown))
			break
		}
		out = append(out, p+" ("+m[p]+")")
	}
	return strings.Join(out, ", ")
}
