# Track 2 Enterprise Agentic Operations Platform: deterministic reference image.
# DETERMINISTIC. NOT LIVE. Not live-verified. Not deployed. Not production-ready.
# Two build targets share one dependency layer: `api` and `ui`.
# Pinned inputs: base image and uv by digest, dependencies by uv.lock (--locked).
# No secrets are baked in: configuration arrives as environment at run time.

FROM python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
WORKDIR /app

FROM base AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.4@sha256:9f130421e930bfbdc563c00740466603f8723158e90297d07957c2294640262b /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

FROM base AS runtime
# Hardening: take the fixed `passwd`/`login.defs` security update (the pinned
# base digest predates it) and drop the package manager, which the runtime
# never uses (it also removes pip's bundled third-party metadata).
RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade passwd login.defs \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/python3.14/site-packages/pip \
        /usr/local/lib/python3.14/site-packages/pip-*.dist-info \
        /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14 \
    && groupadd --system --gid 10001 track2 \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin track2 \
    && mkdir /data \
    && chown 10001:10001 /data
COPY --from=build /app/.venv /app/.venv
COPY src ./src
COPY fixtures ./fixtures
COPY ui ./ui
ENV PATH=/app/.venv/bin:$PATH \
    HOME=/tmp \
    TRACK2_DATA_DIR=/data

FROM runtime AS api
USER 10001:10001
EXPOSE 8080
# Loopback-only by default; the platform sets TRACK2_BIND_ALL and the fixture
# identity acknowledgement explicitly (see docs/DEPLOYMENT_GUIDE.md).
CMD ["python", "-m", "track2.serve"]

FROM runtime AS ui
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "streamlit", "run", "ui/app.py", "--server.headless", "true", "--server.address", "0.0.0.0", "--server.port", "8080", "--browser.gatherUsageStats", "false", "--server.fileWatcherType", "none", "--browser.serverAddress", "localhost"]
