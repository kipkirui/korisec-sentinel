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

Go skeleton for an edge/eBPF collector. Wire in your eBPF maps, nftables
counters, or flow exporter as needed.

```bash
cd sensors/go_collector
go build -o go_collector .
KORISEC_INGEST_BASE=http://korisec-ingest:8081 ./go_collector
```

All collectors emit `RawEvent` objects validated against
`schemas/raw-event.json` (§Appendix A.2).