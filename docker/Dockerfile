# ─────────────────────────────────────────────────────────────────
# Assessment Sandbox — Isolated environment for untrusted codebases
# Supports: Node.js, Python, and mixed stacks
# ─────────────────────────────────────────────────────────────────
FROM ubuntu:24.04

# Prevent interactive prompts during apt installs
ENV DEBIAN_FRONTEND=noninteractive

# ── System dependencies ──────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Core utilities
    curl wget git ca-certificates gnupg \
    # Python
    python3 python3-pip python3-venv python3-dev \
    # Build tools (many assessments need them)
    build-essential \
    # Security / inspection tools
    file binutils strace \
    # Misc
    jq tree less vim \
    && rm -rf /var/lib/apt/lists/*

# ── Node.js (via NodeSource) ─────────────────────────────────────
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# ── Create unprivileged sandbox user ────────────────────────────
RUN useradd -m -s /bin/bash -u 1001 sandbox \
    && mkdir -p /sandbox \
    && chown sandbox:sandbox /sandbox

# ── Python: upgrade pip, install common audit tools ──────────────
RUN pip3 install --break-system-packages --no-cache-dir \
    pip-audit \
    safety \
    bandit \
    semgrep

# ── Node: install common audit / inspection tools globally ───────
RUN npm install -g \
    npm-audit-ci \
    better-npm-audit \
    is-my-node-vulnerable \
    snyk

# ── Working directory ────────────────────────────────────────────
WORKDIR /sandbox
USER sandbox

# Default: drop into bash for manual inspection
CMD ["/bin/bash"]
