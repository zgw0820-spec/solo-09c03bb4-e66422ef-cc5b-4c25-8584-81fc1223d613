# BTF 核验与裁剪平台 — pure Python 3.11 standard library, zero pip deps.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    BTF_HOST=0.0.0.0 \
    BTF_PORT=8080 \
    BTF_DATA_DIR=/data \
    BTF_SAMPLES_DIR=/app/samples \
    BTF_SEED_LIBRARY=1

WORKDIR /app

# Copy only what the service needs (the sample corpus includes the 32 MiB
# memory-acceptance packet and all defective fixtures).
COPY btfplatform /app/btfplatform
COPY samples /app/samples
COPY README.md /app/README.md

RUN mkdir -p /data && \
    python -c "import btfplatform.server; print('package import ok')"

EXPOSE 8080

VOLUME ["/data"]

HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=6 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4).status == 200 else 1)"

# Seed the three legal whitelist fixtures into the library on first boot
# (BTF_SEED_LIBRARY=1 is set above); the HTTP API is the only long-running proc.
CMD ["python", "-m", "btfplatform.cli", "serve"]
