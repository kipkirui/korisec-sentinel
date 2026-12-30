module korisec-sensors

go 1.22

// cilium/ebpf is only needed for the `-tags ebpf` build; golang.org/x/sys is a
// dependency of cilium/ebpf. Run `go mod tidy` (or `make deps`) once to populate
// go.sum; the default `-tags` (none, i.e. /proc) build also requires the module
// graph to be tidied before its first build.
require (
	github.com/cilium/ebpf v0.16.0
	golang.org/x/sys v0.30.0
)
