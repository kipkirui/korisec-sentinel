//go:build linux && ebpf

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// ebpfCollector attaches to the sock:inet_sock_set_state tracepoint and reads
// the ring buffer populated by bpf/tcp_flows.bpf.c.
//
// Prerequisites:
//   - `make generate` (bpf2go) must have produced tcp_flows_bpfel.go /
//     tcp_flows_bpfeb.go in this directory from bpf/tcp_flows.bpf.c.
//   - Runtime BPF privileges: root or CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN).
//
// NOTE: bpf2go names the generated Go fields after the C program/map symbols.
// If the field names below differ from your generated tcp_flows_bpfel.go, adjust
// them (run `make generate` and inspect the generated file).
type ebpfCollector struct {
	objs   *tcpFlowsObjects
	tp     link.Link
	reader *ringbuf.Reader
}

func newEBPFCollector() (Collector, error) {
	objs, err := loadTcpFlowsObjects()
	if err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}
	prog := objs.TraceInetSockSetState
	if prog == nil {
		return nil, fmt.Errorf("eBPF program TraceInetSockSetState not found in generated objects")
	}
	tp, err := link.Tracepoint("sock", "inet_sock_set_state", prog, nil)
	if err != nil {
		return nil, fmt.Errorf("attach tracepoint sock:inet_sock_set_state: %w", err)
	}
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		tp.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	return &ebpfCollector{
		objs:   objs,
		tp:     tp,
		reader: reader,
	}, nil
}

func (c *ebpfCollector) Name() string { return "ebpf" }

// Run blocks reading the ring buffer until ctx is cancelled.
func (c *ebpfCollector) Run(ctx context.Context, onFlow func(FlowEvent)) error {
	go func() {
		<-ctx.Done()
		// Interrupt a pending ringbuf read so Run returns on shutdown.
		_ = c.reader.Close()
		_ = c.tp.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		rec, err := c.reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		// Record.RawSample may span multiple slices; reassemble into one buffer.
		var buf []byte
		for _, part := range rec.RawSample {
			buf = append(buf, part...)
		}
		flow, ok := parseFlowRecord(buf)
		if !ok {
			continue
		}
		onFlow(flow)
	}
}

// flowRecordSize is sizeof(struct korisec_flow_event) from tcp_flows.h.
const flowRecordSize = 44

// parseFlowRecord decodes a raw ringbuf record into a FlowEvent.
//
// The C side stores addresses as contiguous network-order bytes (see
// tcp_flows.h), so the first 32 bytes are used directly as IP bytes. Ports and
// small integer fields are host-order little-endian (eBPF collectors run on
// little-endian amd64/arm64); if you port to a big-endian target, read them
// with binary.BigEndian instead.
func parseFlowRecord(record []byte) (FlowEvent, bool) {
	if len(record) < flowRecordSize {
		return FlowEvent{}, false
	}
	saddr := record[0:16]
	daddr := record[16:32]
	sport := binary.LittleEndian.Uint16(record[32:34])
	dport := binary.LittleEndian.Uint16(record[34:36])
	family := binary.LittleEndian.Uint16(record[36:38])
	// protocol at [38:40]; oldstate/newstate at [40]/[41].

	var srcIP, dstIP string
	switch family {
	case 2: // AF_INET
		srcIP = net.IP(saddr[:4]).String()
		dstIP = net.IP(daddr[:4]).String()
	case 10: // AF_INET6
		srcIP = net.IP(saddr[:16]).String()
		dstIP = net.IP(daddr[:16]).String()
	default:
		return FlowEvent{}, false
	}

	now := time.Now().UTC()
	return FlowEvent{
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   sport,
		DstPort:   dport,
		Proto:     "tcp",
		State:     "ESTABLISHED",
		FirstSeen: now,
		LastSeen:  now,
	}, true
}


