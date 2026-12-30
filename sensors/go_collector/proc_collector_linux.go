//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// procCollector reads the kernel's connection tables as a flow source.
//
// Preferred: /proc/net/nf_conntrack (kernel conntrack — one entry per flow,
// includes state). Fallback: /proc/net/tcp (TCP sockets; ESTABLISHED entries
// with a remote). It polls every interval and emits one FlowEvent per *new*
// ESTABLISHED flow (deduped by tuple, pruned when the flow disappears), so it
// does not spam on already-known connections.
type procCollector struct {
	interval  time.Duration
	conntrack string
	tcp       string

	mu   sync.Mutex
	seen map[string]time.Time
}

func newProcCollector() (Collector, error) {
	conntrack := os.Getenv("KORISEC_PROC_CONNTRACK")
	if conntrack == "" {
		conntrack = "/proc/net/nf_conntrack"
	}
	tcp := os.Getenv("KORISEC_PROC_TCP")
	if tcp == "" {
		tcp = "/proc/net/tcp"
	}
	interval := time.Second
	if v := os.Getenv("KORISEC_PROC_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			interval = d
		}
	}
	return &procCollector{
		interval:  interval,
		conntrack: conntrack,
		tcp:       tcp,
		seen:      make(map[string]time.Time),
	}, nil
}

func (c *procCollector) Name() string { return "proc" }

// Run reads the flow tables every interval, emitting new flows.
func (c *procCollector) Run(ctx context.Context, onFlow func(FlowEvent)) error {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			flows, err := c.readFlows()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				log.Printf("[go-collector] proc read: %v", err)
				continue
			}
			for _, f := range flows {
				onFlow(f)
			}
		}
	}
}

// readFlows returns newly-seen ESTABLISHED flows from conntrack (or the
// /proc/net/tcp fallback), updating the dedupe map and pruning vanished entries.
func (c *procCollector) readFlows() ([]FlowEvent, error) {
	if _, err := os.Stat(c.conntrack); err == nil {
		return c.readConntrack()
	}
	// Fallback to /proc/net/tcp.
	return c.readTCP()
}

func (c *procCollector) readConntrack() ([]FlowEvent, error) {
	data, err := os.ReadFile(c.conntrack)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]FlowEvent, 0, len(lines))
	present := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		flow, ok := parseConntrackLine(line)
		if !ok {
			continue
		}
		key := flowKey(flow)
		present[key] = struct{}{}
		if _, seen := c.seen[key]; seen {
			continue
		}
		if flow.State != "ESTABLISHED" && flow.State != "SYN_SENT" && flow.State != "SYN_RECV" {
			continue
		}
		c.seen[key] = now
		out = append(out, flow)
	}
	// Prune flows that disappeared so re-establishment re-emits.
	for k := range c.seen {
		if _, ok := present[k]; !ok {
			delete(c.seen, k)
		}
	}
	return out, nil
}

func (c *procCollector) readTCP() ([]FlowEvent, error) {
	data, err := os.ReadFile(c.tcp)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]FlowEvent, 0, len(lines))
	present := make(map[string]struct{}, len(lines))
	for _, line := range lines[1:] { // skip header
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local, lok := parseProcEndpoint(fields[1])
		remote, rok := parseProcEndpoint(fields[2])
		if !lok || !rok {
			continue
		}
		// 01 = ESTABLISHED in /proc/net/tcp.
		if fields[3] != "01" {
			continue
		}
		if remote.ip == "0.0.0.0" {
			continue // listener / no remote
		}
		f := FlowEvent{
			SrcIP:     local.ip,
			SrcPort:   local.port,
			DstIP:     remote.ip,
			DstPort:   remote.port,
			Proto:     "tcp",
			State:     "ESTABLISHED",
			FirstSeen: now,
			LastSeen:  now,
		}
		key := flowKey(f)
		present[key] = struct{}{}
		if _, seen := c.seen[key]; seen {
			continue
		}
		c.seen[key] = now
		out = append(out, f)
	}
	for k := range c.seen {
		if _, ok := present[k]; !ok {
			delete(c.seen, k)
		}
	}
	return out, nil
}

type endpoint struct {
	ip   string
	port uint16
}

// parseProcEndpoint parses "hexip:hexport" from /proc/net/tcp.
// The IPv4 hex is byte-swapped (little-endian per 32-bit word); the port hex
// is network order (big-endian).
func parseProcEndpoint(s string) (endpoint, bool) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return endpoint{}, false
	}
	ipHex, portHex := parts[0], parts[1]
	if len(ipHex) != 8 {
		return endpoint{}, false
	}
	raw, err := strconv.ParseUint(ipHex, 16, 32)
	if err != nil {
		return endpoint{}, false
	}
	// Reverse bytes to get dotted-quad.
	b := []byte{byte(raw >> 24), byte(raw >> 16), byte(raw >> 8), byte(raw)}
	ip := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return endpoint{}, false
	}
	return endpoint{ip: ip, port: uint16(port)}, true
}

// parseConntrackLine parses one /proc/net/nf_conntrack line.
func parseConntrackLine(line string) (FlowEvent, bool) {
	var src, dst string
	var sport, dport uint16
	proto := ""
	state := ""
	for _, tok := range strings.Fields(line) {
		switch {
		case strings.HasPrefix(tok, "src="):
			src = strings.TrimPrefix(tok, "src=")
		case strings.HasPrefix(tok, "dst="):
			dst = strings.TrimPrefix(tok, "dst=")
		case strings.HasPrefix(tok, "sport="):
			sport, _ = strconv.ParseUint(strings.TrimPrefix(tok, "sport="), 10, 16)
		case strings.HasPrefix(tok, "dport="):
			dport, _ = strconv.ParseUint(strings.TrimPrefix(tok, "dport="), 10, 16)
		case strings.HasPrefix(tok, "proto="):
			proto = strings.TrimPrefix(tok, "proto=")
		case isConntrackState(tok):
			state = tok
		}
	}
	if src == "" || dst == "" || proto != "tcp" {
		return FlowEvent{}, false
	}
	now := time.Now().UTC()
	return FlowEvent{
		SrcIP:     src,
		SrcPort:   sport,
		DstIP:     dst,
		DstPort:   dport,
		Proto:     "tcp",
		State:     state,
		FirstSeen: now,
		LastSeen:  now,
	}, true
}

// isConntrackState reports whether tok is a conntrack state name.
func isConntrackState(tok string) bool {
	switch tok {
	case "NEW", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT",
		"TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN",
		"CONNTRACK_UNREPLIED", "CONNTRACK_ACKED":
		return true
	}
	return false
}

// flowKey builds a stable dedupe key from a flow tuple.
func flowKey(f FlowEvent) string {
	return fmt.Sprintf("%s:%d->%s:%d/%s", f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Proto)
}
