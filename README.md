# Assessment Sandbox

Safe, Docker-based environment for evaluating untrusted code repositories — particularly
fake recruiter assessments designed to steal credentials or mine cryptocurrency on your machine.

> **Real incident:** This sandbox caught active cryptocurrency mining malware hidden inside a
> fake technical assessment sent via LinkedIn. The malware evaded static analysis, postinstall
> scanning, and `npm audit` — and only triggered during `npm start`. Without this sandbox, it
> would have silently mined crypto on the developer's host machine.
> See `../MALWARE-INCIDENT-REPORT.md` for the full write-up.

---

## Why You Need This

Fake recruiter assessments are a growing attack vector. The pattern is:

1. A "recruiter" contacts you on LinkedIn with an exciting opportunity
2. They send a GitHub repository as a "technical assessment"
3. You clone it, run `npm install && npm start`, and review the code
4. A malicious package quietly installs a crypto miner, exfiltrates credentials, or opens a
   reverse shell — running as **you**, with access to your SSH keys, AWS credentials, browser
   sessions, and entire home directory

The attacks are sophisticated. The source code looks clean. Static analysis finds nothing.
The malware hides in a deeply nested npm dependency and only fires at runtime — after you've
stopped paying close attention. **Never run an unsolicited assessment repo on your host machine.**

---

## Structure

```
assessment-sandbox/
├── docker/
│   ├── Dockerfile          # Ubuntu 24.04 + Node 22 + Python 3 + audit tools
│   └── docker-compose.yml  # Safe (no-net) and net-enabled profiles
├── scripts/
│   └── sandbox.sh          # Main launcher — wraps all Docker complexity
└── claude-prompts/
    └── investigate-repo.md # Paste into Claude Code for AI-assisted codebase audit
```

---

## Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running
- `jq` installed on your host (`brew install jq` on macOS)
- The `sandbox.sh` script made executable (once):

```bash
chmod +x assessment-sandbox/scripts/sandbox.sh
```

---

## The Safe Workflow (Follow This Every Time)

There are **four phases**. Do not skip ahead. The phases are ordered cheapest-to-safest:
static work first, execution last.

```
Phase 1 — Clone safely
Phase 2 — AI-assisted static audit (no code runs)
Phase 3 — Sandboxed dependency audit (no app code runs)
Phase 4 — Run the app inside the sandbox (contained execution)
```

### Phase 1 — Clone Safely

Never just `git clone <url>`. Always disable hooks and block submodules:

```bash
git -c core.hooksPath=/dev/null clone --no-recurse-submodules <repo-url> assessments/<name>
```

**Why:**
- `core.hooksPath=/dev/null` — prevents any `.git/hooks/` scripts from running on clone or
  checkout. Malicious repos sometimes ship active hooks.
- `--no-recurse-submodules` — prevents submodules (which can be separate malicious repos)
  from being fetched automatically.

### Phase 2 — AI-Assisted Static Audit (Read Only, Nothing Runs)

Open Claude Code pointed at the cloned repo and paste the contents of
`claude-prompts/investigate-repo.md` into the prompt.

Claude will work through five phases without executing anything:

| Phase | What it checks |
|---|---|
| Reconnaissance | Directory tree, tech stack, all dependencies, install hooks, binaries, `.env` files |
| Static security scan | `eval`, `exec`, `child_process`, base64 obfuscation, network calls, credential access |
| Architecture summary | Data flow, entry points, external services |
| Docker setup | Generates a safe Dockerfile for the specific project if needed |
| Verdict | LOW / MEDIUM / HIGH risk with specific findings |

**Read the Phase 5 verdict before proceeding.**

> **Important:** Static analysis is necessary but not sufficient. The real-world malware
> described above passed every static check — source code was clean, semgrep found zero
> issues, no install hooks existed. The attack lived in a runtime dependency loaded by
> webpack during `npm start`. Always continue to Phase 3 and 4 even on a clean static verdict.

### Phase 3 — Sandboxed Dependency Audit

Run the sandbox launcher. It will:
- Scan the repo for suspicious patterns (host-side preflight)
- Build the Docker image if not already built
- Mount the repo **read-only** inside an isolated container
- Run `npm audit` / `pip-audit` / `bandit` as appropriate (network only for advisory DBs,
  never executing the repo's own code)

```bash
./assessment-sandbox/scripts/sandbox.sh <path-to-cloned-repo>
```

Example:

```bash
./assessment-sandbox/scripts/sandbox.sh assessments/Lake_Crypto_Card_MVP
```

Review the output. A large number of CVEs is normal for older codebases — look for:
- Critical CVEs with no fix available (may indicate a deliberately poisoned dependency version)
- Packages with install scripts that are not well-known (`bufferutil`, `keccak`, `core-js`
  etc. are fine — random package names are not)
- Any package that looks like a typosquat of a popular one

### Phase 4 — Run the App (Contained Execution)

Only proceed here after Phases 2 and 3. The sandbox ensures:

- Everything runs as an unprivileged user (`sandbox`, UID 1001) — not root
- All Linux capabilities are dropped (`--cap-drop ALL`)
- Your home directory, SSH keys, and credentials are never mounted
- The repo is mounted read-only — malware cannot modify the cloned source
- `/tmp` is an isolated in-memory tmpfs — dropped files vanish when the container exits
- Killing the container destroys every process and artefact instantly

**Option A — Interactive shell (install and explore manually):**

```bash
# Network is needed for npm install; use --net for that step
./assessment-sandbox/scripts/sandbox.sh --net assessments/<name>

# Inside the container — you start in a writable copy at ~/work/repo
npm install
npm test
npm start   # or whatever the start command is
```

**Option B — Run a specific command non-interactively:**

```bash
./assessment-sandbox/scripts/sandbox.sh --cmd "npm test" assessments/<name>
```

**Option C — View a web app in your browser (manual Docker run with port mapping):**

The `sandbox.sh` launcher does not expose ports by default. To view a web app, run Docker
directly with the same security flags plus `-p`:

```bash
docker run --rm \
  --security-opt no-new-privileges:true \
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
  --tmpfs /tmp:size=256m,mode=1777 \
  -v "$(pwd)/assessments/<name>:/sandbox/repo:ro" \
  --user sandbox \
  --network bridge \
  -p 3000:3000 \
  -e BROWSER=none \
  -e CI=false \
  assessment-sandbox:latest bash -c '
    mkdir -p ~/work/repo
    cp -a /sandbox/repo/. ~/work/repo/
    cd ~/work/repo
    npm install
    npm start
  '
```

Then open `http://localhost:3000` in your browser. When done, `Ctrl+C` stops the server
and `--rm` deletes the container and all its contents automatically.

---

## Actively Monitoring During Runtime

Do not just run the app and walk away. While the container runs, check for unexpected
processes in a second terminal — this is exactly how the real malware above was caught:

```bash
# In a second terminal — check process list inside the running container
docker exec <container-name> ps aux

# Watch /tmp for unexpected file drops
docker exec <container-name> ls -la /tmp/

# Check open network connections
docker exec <container-name> cat /proc/net/tcp
```

**Red flags to look for:**

| Signal | What it means |
|---|---|
| Process named after a log file (`npm-compiler.log`, `node-build.log`) | Malware disguising itself |
| `node <something>.dat` running from `/tmp` | Obfuscated payload executing from temp storage |
| Files appearing in `/tmp` that weren't there before | Malware dropper at work |
| Process with all FDs pointing to `/dev/null` | Daemonised hidden process |
| Process with stdin/stdout connected to sockets (not pipes) | C2 channel or reverse shell |
| Unexpected `node_modules/` directory in `/tmp` | Malware installing its own dependencies |
| Very high CPU from an unexpected process | Cryptocurrency miner |

If you see any of these:

```bash
# Kill the container immediately
docker kill <container-name>
docker rm <container-name>

# Verify nothing persists on your host
ps aux | grep -E 'npm-compiler|0001\.dat'
ls /tmp/ | grep -v apple   # macOS
```

---

## What the Sandbox Protects Against

| Threat | Protected? | How |
|---|---|---|
| Malicious `postinstall` / `preinstall` scripts | ✓ | Container-isolated, unprivileged user |
| Runtime malware in `require()`'d packages | ✓ | All processes contained, killed with container |
| Code reading `~/.ssh`, `~/.aws`, `~/.npmrc` | ✓ | Home directory never mounted |
| Credential exfiltration via network | ✓ | `--network none` by default; `bridge` only when needed |
| Code writing to your home directory | ✓ | Repo mounted read-only, home not mounted |
| Crypto miners running on your CPU | ✓ | Contained + easily spotted via `ps aux` |
| Reverse shells phoning home | ✓ | Network blocked by default |
| Malware persisting after you close the terminal | ✓ | `--rm` deletes container and all processes on exit |
| Container escape exploits | ⚠ | Possible — use a full VM for HIGH risk verdicts |

---

## All `sandbox.sh` Options

```
sandbox.sh [OPTIONS] <path-to-repo>

Options:
  -n, --net          Allow network access (needed for npm install)
  -q, --no-audit     Skip the pre-run dependency audit
  -c, --cmd <cmd>    Run a specific command instead of an interactive shell
  -b, --build        Force rebuild the Docker image
  -h, --help         Show help
```

---

## Rebuilding the Docker Image

If the Dockerfile changes, or you want a fresh image with updated tool versions:

```bash
./assessment-sandbox/scripts/sandbox.sh --build assessments/<name>
```

Or directly:

```bash
docker build -t assessment-sandbox:latest assessment-sandbox/docker/
```

---

## Installed Audit Tools (Inside the Container)

| Tool | Purpose |
|---|---|
| `npm audit` | Node dependency vulnerability scan against npm advisory DB |
| `better-npm-audit` | Extended npm audit with better formatting |
| `pip-audit` | Python dependency vulnerability scan |
| `safety` | Python package safety checks |
| `bandit` | Python static security analyser |
| `semgrep` | Multi-language static analysis (supports `--config=auto` for broad coverage) |
| `snyk` | Dependency + code security scanning |
| `strace` | Syscall tracing — useful for watching what a process actually does |
| `file`, `binutils` | Binary inspection tools |

---

## Known Limitations

- **Runtime malware evades postinstall scanning.** The real incident demonstrated that a
  package can be entirely clean during `npm install` and only drop malware when `npm start`
  loads it via `require()`. Always watch the process list during runtime (Phase 4).

- **`semgrep` and static analysis scan the repo's own code, not deep dependency internals.**
  A clean semgrep result does not mean the dependency tree is safe.

- **`npm audit` reports CVEs but cannot detect novel or zero-day supply chain attacks.**
  A 0-vuln audit does not mean a repo is safe to run.

- **Container escapes exist.** The sandbox uses `--cap-drop ALL` and `no-new-privileges`
  which covers all known common escape vectors, but a sophisticated kernel exploit could
  still escape. For repositories from unknown or untrusted sources with a HIGH risk verdict,
  use a throwaway VM (e.g. a free-tier cloud instance you can destroy afterwards).

---

## Quick Reference Card

```
Received a suspicious repo?
│
├─ 1. Clone safely
│     git -c core.hooksPath=/dev/null clone --no-recurse-submodules <url> assessments/<name>
│
├─ 2. Static audit (no execution)
│     Open Claude Code → paste claude-prompts/investigate-repo.md → read verdict
│
├─ 3. Dependency audit (no app code runs)
│     ./assessment-sandbox/scripts/sandbox.sh assessments/<name>
│
├─ 4. Run in sandbox (contained)
│     ./assessment-sandbox/scripts/sandbox.sh --net assessments/<name>
│     → npm install && npm start
│     → in second terminal: docker exec <name> ps aux   (watch for malware)
│
└─ If you see unexpected processes → docker kill <container> immediately
```
