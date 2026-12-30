# Makefile for the KoriSec Go flow collector.
#
# Default build uses the /proc flow source (no privileges, no toolchain beyond Go).
# The eBPF build requires clang/llvm (for bpf2go) and BPF privileges to run.

MODULE  := korisec-sensors
BIN     := go_collector
BIN_EBPF := go_collector_ebpf
BPF_SRC := bpf/tcp_flows.bpf.c
BPF_INC := -Ibpf

.PHONY: deps generate build build-ebpf run fmt vet clean

deps:
	go mod tidy

# Compile the eBPF C program and generate the bpf2go bindings
# (tcp_flows_bpfel.go / tcp_flows_bpfeb.go) next to this file.
generate: deps
	go run github.com/cilium/ebpf/cmd/bpf2go \
		-cflags "-O2 -g" \
		tcp_flows $(BPF_SRC) -- $(BPF_INC)

# Default: /proc flow collector.
build:
	go build -o $(BIN) .

# eBPF collector (after `make generate`).
build-ebpf: generate
	go build -tags ebpf -o $(BIN_EBPF) .

run:
	go run .

fmt:
	gofmt -l -w .

vet:
	go vet ./...

clean:
	rm -f $(BIN) $(BIN_EBPF) tcp_flows_bpfel.go tcp_flows_bpfeb.go
