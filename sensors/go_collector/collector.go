// collector.go — flow collector framework shared by the eBPF and /proc sources.
//
// Both sources produce FlowEvent values; this layer converts them to RawEvent
// objects (validated against schemas/raw-event.json at ingest) and POSTs them
// to the KoriSec ingest API.
//
// Build tags:
//   - default Linux build (`!ebpf`): /proc flow collector (no privileges needed)
//   - `linux && ebpf` build:        kernel eBPF collector (needs clang/bpf2go
//                                   to generate bindings + BPF privileges to run)
//   - non-Linux: stub (no /proc, no eBPF)

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FlowEvent is a single network connection/flow observed by a collector.
type FlowEvent struct {
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	SrcPort   uint16    `json:"src_port"`
	DstPort   uint16    `json:"dst_port"`
	Proto     string    `json:"proto"` // "tcp"
	State     string    `json:"state"` // "ESTABLISHED" etc.
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Collector produces FlowEvents. Implementations: eBPF and /proc.
type Collector interface {
	// Run streams flow events to onFlow until ctx is cancelled.
	Run(ctx context.Context, onFlow func(FlowEvent)) error
	// Name is a short label for logs.
	Name() string
}

// NewCollector builds a collector for the given mode:
//   - "ebpf" — force eBPF (errors if unavailable)
//   - "proc" — force /proc (errors if unsupported)
//   - "auto" — prefer eBPF when compiled in, else /proc
//
// Implemented per platform (see collector_linux.go / collector_other.go).
func NewCollector(mode string) (Collector, error) {
	return newCollector(mode)
}

// ----------------------------------------------------------------------
// RawEvent emission
// ----------------------------------------------------------------------

// uuid4 returns a random UUID4 string (RFC 4122). Used for event ids and
// correlation ids in the RawEvent payload.
func uuid4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback: timestamp-based (extremely unlikely path).
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return hex.EncodeToString(b[:8]) + "-" + hex.EncodeToString(b[8:12]) + "-" +
		hex.EncodeToString(b[12:16]) + "-" + hex.EncodeToString(b[16:20]) + "-" +
		hex.EncodeToString(b[20:])
}

// rawEvent mirrors the wire shape the ingest API expects.
type rawEvent struct {
	ID            string                 `json:"id"`
	Timestamp     string                 `json:"timestamp"`
	SourceAgent   string                 `json:"source_agent"`
	CorrelationID string                 `json:"correlation_id"`
	EventTypeName string                 `json:"event_type"`
	Raw           map[string]interface{} `json:"raw"`
	Normalized    map[string]interface{} `json:"normalized"`
}

// flowToRawEvent converts a FlowEvent into a RawEvent-shaped payload.
func flowToRawEvent(f FlowEvent, sourceAgent string) rawEvent {
	now := f.LastSeen
	if now.IsZero() {
		now = time.Now().UTC()
	}
	remote := net.JoinHostPort(f.DstIP, strconv.Itoa(int(f.DstPort)))

	flow := map[string]interface{}{
		"src_ip":     f.SrcIP,
		"dst_ip":     f.DstIP,
		"src_port":   f.SrcPort,
		"dst_port":   f.DstPort,
		"proto":      f.Proto,
		"state":      f.State,
		"first_seen": f.FirstSeen.UTC().Format(time.RFC3339Nano),
		"last_seen":  f.LastSeen.UTC().Format(time.RFC3339Nano),
	}

	return rawEvent{
		ID:            uuid4(),
		Timestamp:     now.UTC().Format(time.RFC3339Nano),
		SourceAgent:   sourceAgent,
		CorrelationID: uuid4(),
		// Plain flows are "Other"; the analyst/playbooks correlate them.
		EventTypeName: "Other",
		Raw: map[string]interface{}{
			"flow":    flow,
			"source": "go-collector",
		},
		Normalized: map[string]interface{}{
			"endpoint":           remote,
			"method":             "FLOW",
			"ip":                 f.SrcIP,
			"status_code":        0,
			"timestamp_observed": now.UTC().Format(time.RFC3339Nano),
			"flow_proto":         f.Proto,
			"flow_state":         f.State,
		},
	}
}

// ----------------------------------------------------------------------
// Ingest HTTP client
// ----------------------------------------------------------------------

type ingestClient struct {
	base    string
	agent   string
	client  *http.Client
	mu      sync.Mutex
	failing bool
}

func newIngestClient(base, agent string) *ingestClient {
	return &ingestClient{
		base:   strings.TrimRight(base, "/"),
		agent:  agent,
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// emit posts a FlowEvent to the ingest API. Transient failures are logged and
// the emitter continues (the collector loop keeps running).
func (c *ingestClient) emit(ctx context.Context, f FlowEvent) error {
	payload := flowToRawEvent(f, c.agent)
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/events", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("ingest returned %d: %s", resp.StatusCode, snippet)
	}
	return nil
}

// emitLoop drains a channel of FlowEvents, posting each one, logging errors but
// never blocking the producer for long.
func (c *ingestClient) emitLoop(ctx context.Context, flows <-chan FlowEvent) {
	for {
		select {
		case <-ctx.Done():
			// Flush buffered events with a fresh context before exiting.
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for {
				select {
				case f := <-flows:
					_ = c.emit(flushCtx, f)
				default:
					return
				}
			}
		case f := <-flows:
			if err := c.emit(ctx, f); err != nil {
				c.mu.Lock()
				if !c.failing {
					c.failing = true
					log.Printf("[go-collector] ingest error, will retry: %v", err)
				}
				c.mu.Unlock()
			} else {
				c.mu.Lock()
				c.failing = false
				c.mu.Unlock()
			}
		}
	}
}
