# Claude Code — Assessment Codebase Investigation Prompt
# ─────────────────────────────────────────────────────
# Copy-paste this into Claude Code when you want a full
# security + architecture investigation of a new repo.
# ─────────────────────────────────────────────────────

You are helping me safely evaluate an untrusted assessment codebase. 
Work through the following phases in order. Be thorough and flag 
anything suspicious immediately — I received this repo from an 
unverified recruiter and want to understand it before running anything.

---

## PHASE 1 — Reconnaissance (read only, no execution)

1. List the full directory tree (excluding node_modules, .git, __pycache__, dist).
2. Identify the tech stack: language(s), framework(s), package manager.
3. Read and summarise: README.md, package.json / pyproject.toml / go.mod (whichever applies).
4. List ALL dependencies (direct + dev). Flag any you don't recognise or that look like typosquats.
5. Check for install hooks: `postinstall`, `preinstall`, `prepare` in package.json scripts.
6. List any binary files (.so, .dll, .dylib, .exe) — these are red flags in assessment repos.
7. Check for `.env` or `.env.example` files and note what env vars are expected.

---

## PHASE 2 — Static Security Scan (no execution)

Search the codebase for the following patterns and report any matches with file + line number:

**Execution / injection risks:**
- `eval(`, `exec(`, `Function(`, `new Function(`
- `subprocess`, `child_process`, `os.system`, `os.popen`
- `__import__`, `importlib.import_module`

**Obfuscation signals:**
- `base64.b64decode`, `Buffer.from(..., 'base64')`, `atob(`
- Long hex strings or unicode escapes (e.g. `\x41\x42...`)
- Minified or single-character variable names in non-minified files

**Network / exfiltration:**
- `fetch(`, `axios`, `http.get`, `requests.get` — note the URLs being called
- `curl`, `wget` inside any scripts
- Hardcoded IPs or suspicious external URLs

**File system / credential access:**
- `/etc/passwd`, `/etc/shadow`, `~/.ssh`, `~/.aws`, `~/.npmrc`
- `process.env` — list which env vars are accessed

---

## PHASE 3 — Architecture Summary

1. Draw a brief ASCII diagram of the main components and how they connect.
2. Describe the data flow: what comes in, what gets processed, what goes out.
3. Identify the entry point(s) for running the project.
4. Note any external services the code talks to (databases, APIs, auth providers).

---

## PHASE 4 — Docker Setup

Based on what you've found, create a `Dockerfile` and `docker-compose.yml` 
to run this project in isolation:

Requirements:
- Use an official minimal base image appropriate for the stack
- Run as a non-root user
- Expose only the ports actually needed
- Use `--network none` by default unless the app genuinely needs internet
- Add a healthcheck if applicable
- Include a `docker-compose.yml` with sensible defaults
- Add comments explaining non-obvious choices

Also write the exact commands I need to run to:
1. Build the image
2. Start the container
3. Run the tests (if any)
4. Access the app (if it's a web service)

---

## PHASE 5 — Verdict

Summarise your findings:

| Category | Status | Notes |
|---|---|---|
| Suspicious patterns | ✓ / ⚠ / 🚨 | |
| Dependency health | ✓ / ⚠ / 🚨 | |
| Install hooks | ✓ / ⚠ / 🚨 | |
| Binaries present | ✓ / ⚠ / 🚨 | |
| Hardcoded secrets | ✓ / ⚠ / 🚨 | |
| Network calls | ✓ / ⚠ / 🚨 | |

**Overall risk level:** LOW / MEDIUM / HIGH

**My recommendation:** Safe to run / Run in VM only / Do not run

If the risk is MEDIUM or HIGH, explain specifically what you found and 
what I should investigate further before proceeding.

---

## CONSTRAINTS

- Do NOT run any code, install any packages, or execute any scripts in Phase 1–2.
- Do NOT run `npm install` or `pip install` outside the Docker container.
- If you need to inspect a dependency's source, use `npm pack --dry-run` or read the 
  published source on npmjs.com / PyPI — do not install it.
- Flag anything that looks like it was designed to be hard to read.
