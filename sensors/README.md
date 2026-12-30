# Sensors (§10.1, §19.1)

Optional collectors for raw signal ingestion. See `project_plan.md` §2.1 for
the signal domains KoriSec watches.

## sensors/log_collector.py

Tails application/access logs and POSTs normalized `RawEvent` objects to the
KoriSec ingest API (`POST /events`). Run as a sidecar or DaemonSet on app
nodes.

```bash
KORISEC_INGEST_BASE=http://korisec-ingest:8081 \
KORISEC_LOG_PATH=/var/log/app/access.log \
python sensors/log_collector.py
```

## sensors/go_collector/

Go collector that turns kernel flow data into `RawEvent` objects and POSTs them
to the ingest API (`POST /events`). It ships two Linux sources:

- `/proc` (default): polls `/proc/net/nf_conntrack`, falling back to
  `/proc/net/tcp`. No privileges required.
- `ebpf` (opt-in): attaches to the `sock:inet_sock_set_state` tracepoint via an
  eBPF program (`bpf/tcp_flows.bpf.c`) and reads a ring buffer. Requires
  clang/llvm to generate bindings and BPF privileges (root or
  `CAP_BPF`+`CAP_PERFMON`) to run.

Build and run:

```bash
cd sensors/go_collector

# /proc collector (default)
make build
KORISEC_INGEST_BASE=http://korisec-ingest:8081 ./go_collector -mode proc

# eBPF collector (needs `make generate` with clang/llvm, then BPF privileges)
make build-ebpf
sudo ./go_collector_ebpf -mode ebpf
```

Flags: `-mode auto|ebpf|proc` (default `auto`), `-source-agent`.
Environment: `KORISEC_INGEST_BASE`, `KORISEC_SOURCE_AGENT`,
`KORISEC_PROC_INTERVAL` (proc poll duration, default `1s`),
`KORISEC_PROC_CONNTRACK` / `KORISEC_PROC_TCP` (override the proc paths).

Generate the eBPF bindings (once, with clang/llvm installed):

```bash
make generate   # produces tcp_flows_bpfel.go / tcp_flows_bpfeb.go
```

The generated files are build artifacts; add them to `.gitignore` if you prefer
to regenerate on each build. The default `/proc` build has no eBPF dependencies.

All collectors emit `RawEvent` objects validated against
`schemas/raw-event.json` (§Appendix A.2).