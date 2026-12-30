# KoriSec control plane service (Docker build context)
FROM python:3.11-slim

WORKDIR /app

# System deps for any native wheels (kept minimal)
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Make the repo-level `pkg` package importable from this service.
ENV PYTHONPATH=/app:/app/../..

COPY . .

# Run from the service directory; the app import path is `main:app`.
EXPOSE 8080
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
