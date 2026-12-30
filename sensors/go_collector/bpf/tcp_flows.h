// tcp_flows.h — shared constants and the flow event record exchanged between
// the eBPF program (tcp_flows.bpf.c) and userspace.
//
// Target: Linux kernel with the `sock:inet_sock_set_state` tracepoint
// (Linux 5.2+ includes the IPv6 address fields). Requires BPF privileges
// (root or CAP_BPF/CAP_SYS_ADMIN) to load and attach.

#ifndef KORISEC_TCP_FLOWS_H
#define KORISEC_TCP_FLOWS_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// TCP socket states (include/net/tcp_states.h).
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_SYN_RECV 3
#define TCP_FIN_WAIT1 4
#define TCP_FIN_WAIT2 5
#define TCP_TIME_WAIT 6
#define TCP_CLOSE 7
#define TCP_CLOSE_WAIT 8
#define TCP_LAST_ACK 9
#define TCP_LISTEN 10
#define TCP_CLOSING 11
#define TCP_NEW_SYN_RECV 12

// Address families.
#define AF_INET_VAL 2
#define AF_INET6_VAL 10

// Flow event emitted to the ring buffer. Addresses are stored network-order
// (big-endian bytes) so userspace can render them directly as dotted-quad /
// IPv6 text.
struct korisec_flow_event {
	__u32 saddr[4];   // IPv4: 4 bytes; IPv6: first 16 bytes (used as 4x u32)
	__u32 daddr[4];
	__u16 sport;
	__u16 dport;
	__u16 family;
	__u16 protocol;
	__u8  oldstate;
	__u8  newstate;
	__u8  pad[2];
};

#endif // KORISEC_TCP_FLOWS_H
