# Assessment Sandbox

Safe environment for running untrusted assessment repos from recruiters.

## Structure

```
assessment-sandbox/
├── docker/
│   ├── Dockerfile          # Ubuntu 24.04 + Node 22 + Python 3 + audit tools
│   └── docker-compose.yml  # Safe (no-net) and net-enabled profiles
├── scripts/
│   └── sandbox.sh          # Main launcher script
└── claude-prompts/
    └── investigate-repo.md # Paste into Claude Code for full codebase audit
```

## Quick Start

```bash
# Make script executable (once)
chmod +x scripts/sandbox.sh

# Run a repo in isolated sandbox (no network)
./scripts/sandbox.sh ~/Downloads/some-assessment

# Allow network (only if the task genuinely needs it)
./scripts/sandbox.sh --net ~/Downloads/some-assessment

# Run a specific command instead of interactive shell
./scripts/sandbox.sh --cmd "npm test" ~/Downloads/some-assessment

# Force rebuild the Docker image
./scripts/sandbox.sh --build ~/Downloads/some-assessment
```

## Workflow

1. **Investigate first** — paste `claude-prompts/investigate-repo.md` into 
   Claude Code pointed at the repo. Read the Phase 5 verdict.

2. **If verdict is LOW/MEDIUM** — use `sandbox.sh` to run it:
   ```bash
   ./scripts/sandbox.sh ~/path/to/repo
   # Inside container:
   cd /sandbox/repo
   npm install   # safe — contained
   npm test
   ```

3. **If verdict is HIGH** — spin up a throwaway VM instead.

## What the sandbox protects against

| Threat | Protected? |
|---|---|
| Malicious npm/pip install scripts | ✓ Container-isolated |
| Code that reads ~/.ssh, ~/.aws | ✓ Not mounted |
| Code that phones home | ✓ --network none by default |
| Code that writes to your home dir | ✓ Repo mounted read-only |
| Container escape exploits | ⚠ Possible (use VM for HIGH risk) |

## Installed audit tools (inside container)

- `npm audit` — Node dependency vulnerability scan
- `pip-audit` — Python dependency vulnerability scan  
- `bandit` — Python static security analyser
- `semgrep` — Multi-language static analysis
- `better-npm-audit` — Extended npm audit reporting
