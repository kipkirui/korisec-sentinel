// Command go_collector collects network flows on Linux and forwards them to the
// KoriSec ingest API as RawEvent objects.
//
// Sources:
//   - auto (default): eBPF if compiled with `-tags ebpf`, otherwise /proc
//   - ebpf: kernel eBPF (needs `-tags ebpf` at build time + BPF privileges)
//   - proc:  /proc/net/nf_conntrack (fallback /proc/net/tcp), no privileges
//
// Build (default, /proc):
//
//	go build -o go_collector .
//
// Build (eBPF, requires clang/llvm for bpf2go):
//
//	make generate      # once, produces tcp_flows_bpfel.go / tcp_flows_bpfeb.go
//	go build -tags ebpf -o go_collector_ebpf .
//
// Run:
//
//	KORISEC_INGEST_BASE=http://localhost:8081 ./go_collector -mode auto
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	mode := flag.String("mode", "auto", "flow source: auto|ebpf|proc")
	sourceAgent := flag.String("source-agent", "", "source agent tag (default: $KORISEC_SOURCE_AGENT or go-collector)")
	flag.Parse()

	base := ingestBase()
	agent := *sourceAgent
	if agent == "" {
		agent = defaultAgent()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	collector, err := NewCollector(*mode)
	if err != nil {
		log.Fatalf("[go-collector] %v", err)
	}
	log.Printf("[go-collector] source=%s ingest=%s agent=%s", collector.Name(), *mode, base)

	client := newIngestClient(base, agent)
	flows := make(chan FlowEvent, 1024)
	go client.emitLoop(ctx, flows)

	runErr := make(chan error, 1)
	go func() {
		runErr <- collector.Run(ctx, func(f FlowEvent) { flows <- f })
	}()

	select {
	case err := <-runErr:
		if err != nil {
			log.Printf("[go-collector] collector stopped: %v", err)
		}
	case <-ctx.Done():
		if err := <-runErr; err != nil {
			log.Printf("[go-collector] collector stopped: %v", err)
		}
	}
}
