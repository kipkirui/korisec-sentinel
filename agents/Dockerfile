# KoriSec agent worker — monorepo build (needs pkg/)
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
    && rm -rf /var/lib/apt/lists/*

COPY agents/requirements.txt /app/agents/requirements.txt
RUN pip install --no-cache-dir -r /app/agents/requirements.txt

COPY pkg /app/pkg
COPY agents /app/agents
COPY schemas /app/schemas

ENV PYTHONPATH=/app
ENV AGENT_ROLE=sensor
WORKDIR /app
CMD ["python", "-m", "agents"]