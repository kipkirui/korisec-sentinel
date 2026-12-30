// tcp_flows.bpf.c — eBPF flow collector.
//
// Hooks the `sock:inet_sock_set_state` tracepoint and emits a flow event to a
// ring buffer each time a TCP socket enters the ESTABLISHED state. This gives
// real kernel-level connection telemetry (src/dst IP, ports, state) without
// needing netfilter conntrack or /proc polling.
//
// The tracepoint fires for every socket state transition; we filter to TCP
// and to the ESTABLISHED transition to avoid duplicate records for a single
// connection (see the two-flag dedupe below for a more aggressive variant).
//
// Compile with: bpf2go -type FlowEvent tcp_flows bpf/tcp_flows.bpf.c
// (see Makefile: `make generate`).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "tcp_flows.h"

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Detect ESTABLISHED transitions and emit one flow event per new connection.
// A simple in-map dedupe keyed by a coarse tuple prevents re-emitting the same
// connection on repeated probes (belt-and-braces alongside the state filter).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u8);
	__uint(max_entries, 8192);
} seen SEC(".maps");

static __always_inline __u64 flow_key(__u32 s0, __u32 s1, __u32 d0, __u32 d1,
				     __u16 sport, __u16 dport) {
	__u64 k = 0;
	// Mix addresses and ports into a 64-bit key (good enough for dedupe).
	__u64 addr = ((__u64)s0 << 32) | s1;
	__u64 addr2 = ((__u64)d0 << 32) | d1;
	k = addr ^ (addr2 * 0x9E3779B97F4A7C15ULL);
	k ^= ((__u64)sport << 32) | dport;
	return k;
}

SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	if (ctx->protocol != IPPROTO_TCP)
		return 0;

	// Only emit on transition into ESTABLISHED (new flow).
	if (ctx->newstate != TCP_ESTABLISHED)
		return 0;

	__u16 family = ctx->family;
	__u8 oldstate = ctx->oldstate;
	__u8 newstate = ctx->newstate;

	// Build the key for dedupe.
	__u64 key = flow_key(ctx->saddr[0], ctx->saddr[1],
			     ctx->daddr[0], ctx->daddr[1],
			     ctx->sport, ctx->dport);
	__u8 *exists = bpf_map_lookup_elem(&seen, &key);
	if (exists && *exists)
		return 0;
	__u8 one = 1;
	bpf_map_update_elem(&seen, &key, &one, BPF_ANY);

	struct korisec_flow_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->sport = ctx->sport;
	e->dport = ctx->dport;
	e->family = family;
	e->protocol = ctx->protocol;
	e->oldstate = oldstate;
	e->newstate = newstate;

	if (family == AF_INET_VAL) {
		// IPv4: saddr/daddr are 4-byte arrays in the tracepoint.
		__builtin_memcpy(e->saddr, ctx->saddr, 4);
		__builtin_memcpy(e->daddr, ctx->daddr, 4);
	} else if (family == AF_INET6_VAL) {
		// IPv6: 16-byte arrays.
		__builtin_memcpy(e->saddr, ctx->saddr_v6, 16);
		__builtin_memcpy(e->daddr, ctx->daddr_v6, 16);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
