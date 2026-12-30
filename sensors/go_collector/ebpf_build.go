//go:build linux && ebpf

package main

// eBPFBuild is true when compiled with `-tags ebpf`, enabling the kernel
// eBPF collector. It is defined per build so the factory can prefer eBPF in
// "auto" mode.
const eBPFBuild = true
