# syntax=docker/dockerfile:1
FROM python:3.12.12-slim-bookworm AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/common:/app/worker
# nmap: scanning; wireguard-tools: `wg`; openvpn; iproute2: `ip`; util-linux: unshare/nsenter.
# No kernel modules are installed: WireGuard must be available in the host kernel (Linux >= 5.6).
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap wireguard-tools openvpn iproute2 util-linux ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY requirements/worker.txt /tmp/requirements.txt
RUN pip install --require-hashes --no-deps -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY common /app/common
COPY worker /app/worker
WORKDIR /app/worker
# Runs as root *inside the container* but with all capabilities dropped except NET_ADMIN and
# NET_RAW (see docker-compose.yml). The shared DB is reached through supplementary group 10001.
ENTRYPOINT ["sh", "-c", "umask 0007 && exec python -m scanworker.main"]

# ---- live namespace tests, run with the same caps/seccomp as the real worker (make test-live)
FROM runtime AS livetest
COPY requirements/web.txt requirements/test.txt /tmp/
RUN pip install --require-hashes --no-deps -r /tmp/web.txt -r /tmp/test.txt
COPY web /app/web
COPY tests /app/tests
COPY pyproject.toml /app/pyproject.toml
WORKDIR /app
ENV PYTHONPATH=/app/common:/app/web:/app/worker MES_LIVE_TESTS=1
ENTRYPOINT []
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "tests/integration", "tests/test_worker.py"]
