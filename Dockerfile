# socassist's services (watch, chat serve, purge) as a container image.
# Build: docker build -t socassist .   Run: deploy/compose/ (docs/deployment.md, "Containers").
# Base images are pinned by digest; Dependabot proposes the updates.

FROM ghcr.io/astral-sh/uv:0.10.9@sha256:10902f58a1606787602f303954cea099626a4adb02acbac4c69920fe9d278f82 AS uv

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /opt/socassist
# The locked dependencies first: a layer that survives code changes.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
LABEL org.opencontainers.image.title="socassist" \
      org.opencontainers.image.description="SOC assistant: detection, grounded LLM triage, human-approved response" \
      org.opencontainers.image.source="https://github.com/ngleko/sre-soc-assistant" \
      org.opencontainers.image.licenses="MIT"
# A fixed, unprivileged account: the data volume is created for it, mode 700.
RUN groupadd --system --gid 10001 socassist \
 && useradd --system --uid 10001 --gid socassist --home-dir /var/lib/socassist \
      --shell /usr/sbin/nologin socassist \
 && install -d -m 700 -o socassist -g socassist /var/lib/socassist
WORKDIR /opt/socassist
COPY --from=build /opt/socassist/.venv ./.venv
# The runbooks and their seal, owned by root: the service reads them, cannot change them. Mount
# your own reviewed and sealed copy over this folder (docs/deployment.md).
COPY knowledge ./knowledge
ENV PATH=/opt/socassist/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOCA_HOME=/opt/socassist \
    SOCA_DATA_DIR=/var/lib/socassist \
    SOCA_LOG_FORMAT=json \
    SOCA_MODE=production \
    SOCA_SERVICE=watch
USER socassist:socassist
VOLUME ["/var/lib/socassist"]
EXPOSE 8090
# Alive means "still beating": a stale or stopped service fails; a degraded one (the indexer is
# down) stays up, since a restart would not fix it, and monitoring sees it through `health`.
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 \
  CMD socassist health -s "$SOCA_SERVICE" > /dev/null; [ $? -lt 2 ]
ENTRYPOINT ["socassist"]
CMD ["doctor"]
