# KoriSec agent worker — one deployable worker per role (§10, §19.3)
# AGENT_ROLE env selects the role: sensor | analyst | blocker | deceptor | notifier | orchestrator
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ENV PYTHONPATH=/app:/app/../..

COPY . .

ENV AGENT_ROLE=sensor
CMD ["python", "-m", "agents"]
