FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UNISON_DB_PATH=/data/unison.sqlite3 \
    UNISON_REQUIRE_AUTH=1 \
    UNISON_REQUIRE_ENCRYPTION=1

WORKDIR /opt/unison

COPY pyproject.toml README.md ./
COPY unison ./unison

RUN python -m pip install --no-cache-dir --no-compile ".[encrypted]" \
    && mkdir -p /data \
    && chown 10001:10001 /data

USER 10001:10001

VOLUME ["/data"]

ENTRYPOINT ["unison"]
CMD ["--help"]
