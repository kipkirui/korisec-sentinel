# KoriSec control plane (monorepo build: pkg + service)
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY services/control-plane/requirements.txt /app/services/control-plane/requirements.txt
RUN pip install --no-cache-dir -r /app/services/control-plane/requirements.txt

COPY pkg /app/pkg
COPY schemas /app/schemas
COPY services/control-plane /app/services/control-plane

ENV PYTHONPATH=/app
WORKDIR /app/services/control-plane

EXPOSE 8080
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]