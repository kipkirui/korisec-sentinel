// Package main is a Go skeleton for an edge/eBPF sensor collector (§10.1).
//
// This collector runs at the edge (eBPF/XDP, sidecar, or DaemonSet) and
// forwards network/flow signals to the KoriSec ingest API. It is intentionally
// a skeleton — wire in your eBPF maps, nftables counters, or flow exporter
// as needed.
//
// Build:
//   go build -o sensors/go_collector/go_collector ./sensors/go_collector
//
// Run:
//   KORISEC_INGEST_BASE=http://korisec-ingest:8081 ./go_collector
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type rawEvent struct {
	SourceAgent string                 `json:"source_agent"`
	EventType   string                 `json:"event_type"`
	Normalized  map[string]interface{} `json:"normalized"`
	Raw         map[string]interface{} `json:"raw"`
}

func main() {
	ingestBase := os.Getenv("KORISEC_INGEST_BASE")
	if ingestBase == "" {
		ingestBase = "http://localhost:8081"
	}
	sourceAgent := os.Getenv("KORISEC_SOURCE_AGENT")
	if sourceAgent == "" {
		sourceAgent = "go-collector"
	}

	fmt.Printf("[go-collector] forwarding to %s/events\n", ingestBase)

	// Phase 0: placeholder — emit a heartbeat every 30s.
	for {
		evt := rawEvent{
			SourceAgent: sourceAgent,
			EventType:   "TrafficAnomaly",
			Normalized: map[string]interface{}{
				"endpoint":           "/health",
				"method":             "GET",
				"timestamp_observed": time.Now().UTC().Format(time.RFC3339),
				"source":             "go-collector",
			},
			Raw: map[string]interface{}{"type": "heartbeat"},
		}
		if err := postEvent(ingestBase, evt); err != nil {
			fmt.Fprintf(os.Stderr, "[go-collector] emit error: %v\n", err)
		}
		time.Sleep(30 * time.Second)
	}
}

func postEvent(base string, evt rawEvent) error {
	body, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	resp, err := http.Post(base+"/events", "application/json", io.NopCloser(bytesReader(body)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ingest returned %d", resp.StatusCode)
	}
	return nil
}

type bytesReader []byte

func (b bytesReader) Read(p []byte) (int, error) {
	if len(b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b)
	b = b[n:]
	return n, nil
}
