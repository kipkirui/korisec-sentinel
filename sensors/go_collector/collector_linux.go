//go:build linux

package main

import (
	"errors"
	"fmt"
)

// newCollector selects a flow collector on Linux.
//
//	ebpf — force kernel eBPF (compiled in with -tags ebpf)
//	proc — force /proc/net flow reading
//	auto — prefer eBPF when compiled in, else /proc
func newCollector(mode string) (Collector, error) {
	switch mode {
	case "ebpf":
		if !eBPFBuild {
			return nil, errors.New("eBPF collector not compiled in (build with -tags ebpf)")
		}
		return newEBPFCollector()
	case "proc":
		return newProcCollector()
	case "auto":
		if eBPFBuild {
			return newEBPFCollector()
		}
		return newProcCollector()
	default:
		return nil, fmt.Errorf("unknown mode %q (want ebpf|proc|auto)", mode)
	}
}
