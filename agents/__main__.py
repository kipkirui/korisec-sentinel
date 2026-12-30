"""Agent worker entrypoint.

Run a single role:

    AGENT_ROLE=sentinel python -m agents
    AGENT_ROLE=hypothesis python -m agents
    AGENT_ROLE=patcher python -m agents
    AGENT_ROLE=deployment python -m agents
    AGENT_ROLE=recon python -m agents
    AGENT_ROLE=redteam python -m agents
    AGENT_ROLE=playbook python -m agents

§19.3: `AGENT_ROLE` env selects the role; `korisec-agent-worker` container
scales horizontally with this variable.
"""

from __future__ import annotations

import os
import sys

from pkg.bus import MemoryBus
from pkg.memory import MemoryStore

from agents.base import AgentBase
from agents.sensor import SensorAgent
from agents.analyst import AnalystAgent
from agents.blocker import BlockerAgent
from agents.deceptor import DeceptorAgent
from agents.notifier import NotifierAgent
from agents.orchestrator import OrchestratorAgent
from agents.sentinel import SentinelAgent
from agents.hypothesis import HypothesisAgent
from agents.patcher import PatcherAgent
from agents.deployment import DeploymentAgent
from agents.recon import ReconAgent
from agents.redteam import RedTeamerAgent
from agents.playbook import PlaybookCuratorAgent

ROLE_CLASSES: dict[str, type[AgentBase]] = {
    "sensor": SensorAgent,
    "analyst": AnalystAgent,
    "blocker": BlockerAgent,
    "deceptor": DeceptorAgent,
    "notifier": NotifierAgent,
    "orchestrator": OrchestratorAgent,
    "sentinel": SentinelAgent,
    "hypothesis": HypothesisAgent,
    "patcher": PatcherAgent,
    "deployment": DeploymentAgent,
    "recon": ReconAgent,
    "redteam": RedTeamerAgent,
    "playbook": PlaybookCuratorAgent,
}


def main() -> int:
    role = os.getenv("AGENT_ROLE", "sensor").lower()
    cls = ROLE_CLASSES.get(role)
    if cls is None:
        print(f"unknown AGENT_ROLE={role!r}; valid: {sorted(ROLE_CLASSES)}")
        return 1

    bus = MemoryBus()
    store = MemoryStore()
    agent = cls(role=role, bus=bus, store=store)
    agent.start()
    return 0


if __name__ == "__main__":
    sys.exit(main())
