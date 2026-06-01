# threat-automation — production-oriented base image
FROM python:3.11-slim-bookworm

LABEL org.opencontainers.image.title="threat-automation"
LABEL org.opencontainers.image.description="Cybersecurity AI threat automation platform"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    APP_ENV=production

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --create-home --uid 1000 appuser \
    && chown -R appuser:appuser /app
USER appuser

# Kubernetes-friendly: override CMD per deployment (worker, scheduler, api)
CMD ["python", "-c", "from utils.logging import setup_logging; setup_logging(); print('threat-automation ready')"]
