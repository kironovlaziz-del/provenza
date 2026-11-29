package bpfobj

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf/btf"
)

// The Go mirrors must have the C layouts.
func TestLayouts(t *testing.T) {
	spec, err := Spec()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]uintptr{
		"cg_entry":      unsafe.Sizeof(CgEntry{}),
		"wl_key":        unsafe.Sizeof(WlKey{}),
		"wl_cfg":        unsafe.Sizeof(WlCfg{}),
		"lpm4":          unsafe.Sizeof(LPM4{}),
		"lpm6":          unsafe.Sizeof(LPM6{}),
		"globals":       unsafe.Sizeof(Globals{}),
		"event":         unsafe.Sizeof(Event{}),
		"mkdir_event":   unsafe.Sizeof(MkdirEvent{}),
		"self_cfg":      unsafe.Sizeof(SelfCfg{}),
		"inode_key":     unsafe.Sizeof(InodeKey{}),
		"name_key":      unsafe.Sizeof(NameKey{}),
		"workdir_key":   unsafe.Sizeof(WorkdirKey{}),
		"file_event":    unsafe.Sizeof(FileEvent{}),
		"file_cfg":      unsafe.Sizeof(FileCfg{}),
		"exec_name_key": unsafe.Sizeof(ExecNameKey{}),
	}
	for name, size := range cases {
		var s *btf.Struct
		if err := spec.Types.TypeByName(name, &s); err != nil {
			if errors.Is(err, btf.ErrNotFound) {
				t.Errorf("%s: not in the object's BTF", name)
				continue
			}
			t.Fatal(err)
		}
		if uintptr(s.Size) != size {
			t.Errorf("%s: C %d bytes, Go %d", name, s.Size, size)
		}
	}
	all := append(append(append([]string{}, CoreProgs...), LSMProgs...), MkdirProgs...)
	for _, p := range append(append(all, TamperProgs...), ProtectProgs...) {
		if spec.Programs[p] == nil {
			t.Errorf("program %s missing", p)
		}
	}
}
