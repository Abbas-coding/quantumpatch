# Multi-stage, non-root, digest-pinned container image for the QuantumPatch CLI.
# Build from the repository root:
#   docker build -f packages/cli/Dockerfile -t quantumpatch-cli:local .
# Run offline against a mounted repository:
#   docker run --rm --network none -v "$PWD:/workspace:ro" quantumpatch-cli:local scan /workspace

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY packages/engine ./packages/engine
COPY packages/cli ./packages/cli

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "./packages/engine[parsers]" "./packages/cli"


FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"

# git is used by `quantumpatch scan --diff`; ca-certificates by `tls-probe`
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv

RUN groupadd --gid 10001 quantumpatch \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin quantumpatch \
    && mkdir -p /workspace \
    && chown quantumpatch:quantumpatch /workspace

USER quantumpatch
WORKDIR /workspace

ENTRYPOINT ["quantumpatch"]
CMD ["--help"]
