"""KoriSec audit: append-only audit writer + NDJSON export (§16, §20.9, §21.3).

Immutable audit entries with hash-chain tamper evidence, exportable as NDJSON
for SIEM forwarding.
"""

from .writer import AuditEntry, AuditWriter, MemoryAuditWriter
from .postgres import PostgresAuditWriter

__all__ = ["AuditEntry", "AuditWriter", "MemoryAuditWriter", "PostgresAuditWriter"]
