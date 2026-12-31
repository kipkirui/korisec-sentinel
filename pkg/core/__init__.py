"""KoriSec core shared library.

Owns data model validation, identifiers, and the shared event types used by
every agent and service. See project_plan.md §19.2 and Appendix A.
"""

__version__ = "0.1.1"

from .bus import Event, EventPublisher  # noqa: F401
from .identifiers import now_iso, new_correlation_id, new_uuid  # noqa: F401
from .models import (  # noqa: F401
    AttackCampaign,
    CodeContext,
    CommonMetadata,
    DefenseAction,
    DeploymentStatus,
    HoneypotActivity,
    PatchProposal,
    RawEvent,
    VulnerabilityHypothesis,
)
from .validation import validate_instance, load_schema  # noqa: F401

__all__ = [
    "__version__",
    "now_iso",
    "new_correlation_id",
    "new_uuid",
    "Event",
    "EventPublisher",
    "CommonMetadata",
    "RawEvent",
    "AttackCampaign",
    "DefenseAction",
    "HoneypotActivity",
    "CodeContext",
    "VulnerabilityHypothesis",
    "PatchProposal",
    "DeploymentStatus",
    "validate_instance",
    "load_schema",
]
