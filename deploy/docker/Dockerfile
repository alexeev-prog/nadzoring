# Web dashboard image for Nadzoring.
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t nadzoring-web:latest .
# Optional Rust acceleration: install a compatible nadzoring-native wheel into
# the build context (native/dist/) and pass --build-arg INSTALL_NATIVE=true.
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
ARG INSTALL_NATIVE=false
COPY pyproject.toml README.md ./
COPY src ./src
COPY native ./native
RUN pip wheel --no-cache-dir --wheel-dir /wheels .
RUN if [ "$INSTALL_NATIVE" = "true" ]; then \
      cp native/dist/*.whl /wheels/ 2>/dev/null || true; \
    fi

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    XDG_STATE_HOME=/var/lib/nadzoring/state \
    XDG_CONFIG_HOME=/var/lib/nadzoring/config \
    HOME=/var/lib/nadzoring

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    dnsutils \
    iproute2 \
    iputils-ping \
    net-tools \
    procps \
    traceroute \
    whois \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/nadzoring --shell /usr/sbin/nologin nadzoring \
    && mkdir -p /var/lib/nadzoring/state /var/lib/nadzoring/config /var/lib/nadzoring/reports \
    && chown -R 10001:10001 /var/lib/nadzoring

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels nadzoring 'nadzoring-native' 2>/dev/null || pip install --no-cache-dir --no-index --find-links=/wheels nadzoring \
    && rm -rf /wheels

WORKDIR /var/lib/nadzoring
USER 10001:10001
EXPOSE 8765
VOLUME ["/var/lib/nadzoring/state", "/var/lib/nadzoring/config"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=3)"]

ENTRYPOINT ["nadzoring"]
CMD ["web", "serve", "--host", "0.0.0.0", "--port", "8765", "--allow-remote", "--cookie-secure"]
