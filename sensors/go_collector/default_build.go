//go:build linux && !ebpf

package main

// eBPFBuild is false by default: the default Linux build uses the /proc flow
// collector (no privileges required). Build with `-tags ebpf` to enable the
// kernel eBPF collector (requires clang/bpf2go and BPF privileges at runtime).
const eBPFBuild = false
