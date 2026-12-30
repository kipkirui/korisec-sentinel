//go:build linux && !ebpf

package main

import "errors"

// newEBPFCollector reports that the eBPF collector is not compiled into this
// build. Rebuild with `-tags ebpf` to enable it (requires clang/llvm for
// bpf2go and BPF privileges to load/attach).
func newEBPFCollector() (Collector, error) {
	return nil, errors.New("eBPF collector not compiled in (build with -tags ebpf)")
}
