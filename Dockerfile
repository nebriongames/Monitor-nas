FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PORT=9184 \
    TZ=UTC \
    TRUENAS_URL=https://127.0.0.1 \
    TRUENAS_VERIFY_SSL=false \
    DEFAULT_LANGUAGE=en \
    PUID=568 \
    PGID=568

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iputils-ping smartmontools \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY entrypoint.py /app/entrypoint.py
COPY app /app/app
COPY assets /app/assets

RUN mkdir -p /data/config /data/plugins /data/history \
    && (getent group 568 >/dev/null || groupadd --system --gid 568 monitor) \
    && (id -u 568 >/dev/null 2>&1 || useradd --system --uid 568 --gid 568 --home /app --shell /usr/sbin/nologin monitor) \
    && chown -R 568:568 /data /app

# Host networking needs the process to start as root so it can bind, read /proc and /sys,
# then drop to PUID:PGID after fixing /data ownership.
USER root

EXPOSE 9184

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,urllib.request; p=os.environ.get('PORT') or '9184'; urllib.request.urlopen('http://127.0.0.1:%s/health'%p, timeout=3)"

ENTRYPOINT ["python", "/app/entrypoint.py"]
