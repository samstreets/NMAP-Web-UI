# syntax=docker/dockerfile:1
# ---- runtime image for the web UI -------------------------------------------------
FROM python:3.12.12-slim-bookworm AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/common:/app/web
COPY requirements/web.txt /tmp/requirements.txt
RUN pip install --require-hashes --no-deps -r /tmp/requirements.txt && rm /tmp/requirements.txt \
 && useradd --system --uid 10001 --user-group --home-dir /nonexistent --shell /usr/sbin/nologin app \
 && mkdir -p /data && chown 10001:10001 /data && chmod 2770 /data
COPY common /app/common
COPY web /app/web
COPY web/entrypoint.sh /usr/local/bin/web-entrypoint
WORKDIR /app/web
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/web-entrypoint"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--no-server-header", "--workers", "1"]

# ---- test image: web + worker code + test deps (make test) -------------------------
FROM runtime AS test
USER root
COPY requirements/test.txt requirements/worker.txt /tmp/
RUN pip install --require-hashes --no-deps -r /tmp/test.txt -r /tmp/worker.txt
COPY worker /app/worker
COPY tests /app/tests
COPY pyproject.toml /app/pyproject.toml
WORKDIR /app
ENV PYTHONPATH=/app/common:/app/web:/app/worker
USER 10001:10001
ENTRYPOINT []
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "tests"]
