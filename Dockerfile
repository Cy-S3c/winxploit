# =============================================================================
# Winxploit - Multi-Stage Docker Build
# =============================================================================
# Unified Windows Privilege Escalation Framework for Authorized Pentesting
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Builder
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

LABEL stage="builder"

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    libffi-dev \
    libssl-dev \
    libpq-dev \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy project files
COPY pyproject.toml ./
COPY src/ ./src/

# Install the package and all dependencies into a virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
    && pip install --no-cache-dir .

# ---------------------------------------------------------------------------
# Stage 2: Runtime
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

LABEL maintainer="D4RK V0RT3X <contact@hackchive.com>"
LABEL org.opencontainers.image.title="Winxploit"
LABEL org.opencontainers.image.description="Unified Windows Privilege Escalation Framework"
LABEL org.opencontainers.image.version="0.1.0"
LABEL org.opencontainers.image.vendor="Hackchive Labs"
LABEL org.opencontainers.image.licenses="Proprietary"
LABEL org.opencontainers.image.source="https://github.com/Cy-S3c/Winxploit"

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    libcairo2 \
    libpango-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libffi8 \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd --gid 1000 winxploit \
    && useradd --uid 1000 --gid winxploit --shell /bin/bash --create-home winxploit

# Copy the virtual environment from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Set up working directory and data directories
WORKDIR /opt/winxploit

RUN mkdir -p /opt/winxploit/data \
    /opt/winxploit/logs \
    /opt/winxploit/loot \
    /opt/winxploit/workspaces \
    && chown -R winxploit:winxploit /opt/winxploit

# Copy source code and config
COPY --chown=winxploit:winxploit src/ ./src/
COPY --chown=winxploit:winxploit config/ ./config/

# Switch to non-root user
USER winxploit

# Environment variables
ENV WINXPLOIT_HOME="/opt/winxploit/data"
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Expose API port
EXPOSE 8443

# Health check - verify the package is importable (no API assumption)
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import winxploit; print('ok')" || exit 1

ENTRYPOINT ["winxploit"]
