FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    ROLE=central \
    PORT=9184 \
    TZ=America/Sao_Paulo \
    TRUENAS_VERIFY_SSL=false \
    DEFAULT_LANGUAGE=pt-BR

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iputils-ping smartmontools \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY entrypoint.py /app/entrypoint.py
COPY app /app/app
COPY plugins /app/plugins
COPY examples /app/examples
COPY assets /app/assets

RUN mkdir -p /data/config /data/plugins /data/history \
    && useradd --system --uid 568 --home /app --shell /usr/sbin/nologin monitor \
    && chown -R monitor:monitor /data /app

# central/peer/externo leem /proc e /sys; root no container facilita network_mode: host
USER root

EXPOSE 9184 9384

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,urllib.request; role=(os.environ.get('ROLE') or os.environ.get('MODE') or 'central').lower(); p=os.environ.get('PORT') or ('9384' if role in ('peer','externo','external','remote') else '9184'); urllib.request.urlopen('http://127.0.0.1:%s/health'%p, timeout=3)"

ENTRYPOINT ["python", "/app/entrypoint.py"]
