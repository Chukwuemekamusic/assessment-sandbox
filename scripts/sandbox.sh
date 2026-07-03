#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
#  sandbox.sh — Safe Assessment Sandbox Launcher
#  Usage: ./sandbox.sh [OPTIONS] <path-to-repo>
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

# ── Colours ────────────────────────────────────────────────────────
RED=$'\033[0;31m'; YELLOW=$'\033[1;33m'; GREEN=$'\033[0;32m'
CYAN=$'\033[0;36m'; BOLD=$'\033[1m'; RESET=$'\033[0m'

# ── Defaults ───────────────────────────────────────────────────────
NETWORK_MODE="none"      # safe by default
INTERACTIVE=true
RUN_AUDIT=true
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER_DIR="$(cd "$SCRIPT_DIR/../docker" && pwd)"
IMAGE_NAME="assessment-sandbox:latest"

# ── Help ───────────────────────────────────────────────────────────
usage() {
  cat <<EOF
${BOLD}sandbox.sh${RESET} — Run untrusted assessment repos safely in Docker

${BOLD}Usage:${RESET}
  ./sandbox.sh [OPTIONS] <path-to-repo>

${BOLD}Options:${RESET}
  -n, --net          Allow network access (use only if assessment requires it)
  -q, --no-audit     Skip pre-run static audit
  -c, --cmd <cmd>    Run a specific command instead of interactive shell
  -b, --build        Force rebuild the Docker image
  -h, --help         Show this help

${BOLD}Examples:${RESET}
  ./sandbox.sh ~/Downloads/assessment-repo
  ./sandbox.sh --net ~/Downloads/assessment-repo
  ./sandbox.sh --cmd "npm test" ~/Downloads/assessment-repo
  ./sandbox.sh --build ~/Downloads/assessment-repo

${BOLD}What it does:${RESET}
  1. Scans the repo for suspicious patterns (pre-flight check)
  2. Runs npm audit / pip-audit / bandit as appropriate
  3. Mounts the repo read-only inside a network-isolated container
  4. Drops you into a shell (or runs your command)
EOF
  exit "${1:-0}"
}

# ── Argument parsing ───────────────────────────────────────────────
FORCE_BUILD=false
CMD=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -n|--net)        NETWORK_MODE="bridge"; shift ;;
    -q|--no-audit)   RUN_AUDIT=false; shift ;;
    -c|--cmd)        CMD="$2"; INTERACTIVE=false; shift 2 ;;
    -b|--build)      FORCE_BUILD=true; shift ;;
    -h|--help)       usage ;;
    -*)              echo "Unknown option: $1" >&2; usage 1 ;;
    *)               REPO_PATH="$1"; shift ;;
  esac
done

# ── Validate repo path ─────────────────────────────────────────────
if [[ -z "${REPO_PATH:-}" ]]; then
  echo -e "${RED}Error:${RESET} No repo path provided." >&2
  usage 1
fi

if [[ ! -d "$REPO_PATH" ]]; then
  echo -e "${RED}Error:${RESET} Directory not found: $REPO_PATH" >&2
  exit 1
fi

# Resolve to an absolute path (portable; avoids requiring GNU realpath)
REPO_PATH="$(cd "$REPO_PATH" && pwd)"

# ══════════════════════════════════════════════════════════════════
# 1. PRE-FLIGHT: Static pattern scan (runs on HOST, before Docker)
# ══════════════════════════════════════════════════════════════════
preflight_scan() {
  echo -e "\n${CYAN}${BOLD}── Pre-flight Scan ──────────────────────────────────${RESET}"
  local warnings=0

  # Dangerous patterns to grep for, stored as parallel "pattern" then
  # "description" entries. Plain indexed arrays keep this compatible with
  # the bash 3.2 that ships with macOS (no associative arrays).
  local patterns=(
    "eval("            "Dynamic eval — potential code injection"
    "exec("            "Shell exec call"
    "subprocess"       "Subprocess / shell execution"
    "__import__"       "Dynamic import — obfuscation signal"
    "base64.b64decode" "Base64 decode — common obfuscation"
    "child_process"    "Node child_process — shell execution"
    "require('fs')"    "Node filesystem access"
    "require(\"fs\")"  "Node filesystem access"
    "curl"             "Network download in code (curl)"
    "wget"             "Network download in code (wget)"
    "process.env"      "Env var access (may leak secrets)"
    "/etc/passwd"      "Sensitive file access attempt"
    ".ssh"             "SSH directory access"
  )

  # -F: fixed-string match — portable across GNU/BSD grep and avoids
  # treating pattern punctuation (parens, dots) as regex metacharacters
  local i pattern desc
  for ((i = 0; i < ${#patterns[@]}; i += 2)); do
    pattern="${patterns[i]}"
    desc="${patterns[i + 1]}"
    matches=$(grep -rFn "$pattern" "$REPO_PATH" \
      --include="*.py" --include="*.js" --include="*.ts" \
      --include="*.sh" --include="*.mjs" --include="*.cjs" \
      2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -5 || true)

    if [[ -n "$matches" ]]; then
      echo -e "  ${YELLOW}⚠  ${desc}${RESET}"
      echo "$matches" | sed 's/^/     /'
      ((++warnings))
    fi
  done

  # Check for postinstall hooks
  if [[ -f "$REPO_PATH/package.json" ]]; then
    hooks=$(jq -r '.scripts | to_entries[] | select(.key | test("install|postinstall|preinstall|prepare")) | "\(.key): \(.value)"' \
      "$REPO_PATH/package.json" 2>/dev/null || true)
    if [[ -n "$hooks" ]]; then
      echo -e "  ${RED}🚨 Install hooks found in package.json:${RESET}"
      echo "$hooks" | sed 's/^/     /'
      ((++warnings))
    fi
  fi

  # Check for compiled binaries
  binaries=$(find "$REPO_PATH" -not -path "*/.git/*" -not -path "*/node_modules/*" \
    \( -name "*.so" -o -name "*.dylib" -o -name "*.dll" -o -name "*.exe" \) 2>/dev/null || true)
  if [[ -n "$binaries" ]]; then
    echo -e "  ${RED}🚨 Compiled binaries found:${RESET}"
    echo "$binaries" | sed 's/^/     /'
    ((++warnings))
  fi

  if [[ $warnings -eq 0 ]]; then
    echo -e "  ${GREEN}✓ No obvious suspicious patterns found${RESET}"
  else
    echo -e "\n  ${YELLOW}${warnings} warning(s) found. Proceeding in isolated container.${RESET}"
  fi
}

# ══════════════════════════════════════════════════════════════════
# 2. DEPENDENCY AUDIT (runs inside Docker after mount)
# ══════════════════════════════════════════════════════════════════
audit_cmd() {
  local audit_script=""

  # Node audit. Generate a lockfile first (with scripts disabled) so
  # `npm audit` works even when the repo ships none. Runs in the writable
  # working copy that the container bootstrap drops us into.
  if [[ -f "$REPO_PATH/package.json" ]]; then
    audit_script+='
echo "── npm audit ──────────────────────────────────────"
npm install --package-lock-only --ignore-scripts 2>&1 || true
npm audit --audit-level=moderate 2>&1 || true
'
  fi

  # Python dependency audit
  if [[ -f "$REPO_PATH/requirements.txt" ]]; then
    audit_script+='
echo "── pip-audit ──────────────────────────────────────"
pip-audit -r requirements.txt 2>&1 || true
'
  fi

  # Python static analysis (offline)
  if [[ -f "$REPO_PATH/pyproject.toml" ]]; then
    audit_script+='
echo "── bandit ─────────────────────────────────────────"
bandit -r . -ll 2>&1 || true
'
  fi

  echo "$audit_script"
}

# ══════════════════════════════════════════════════════════════════
# 3. BUILD IMAGE (if needed)
# ══════════════════════════════════════════════════════════════════
build_image() {
  echo -e "\n${CYAN}${BOLD}── Building sandbox image ───────────────────────────${RESET}"
  docker build -t "$IMAGE_NAME" "$DOCKER_DIR" --quiet
  echo -e "  ${GREEN}✓ Image ready: $IMAGE_NAME${RESET}"
}

# ══════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════
main() {
  echo -e "${BOLD}${CYAN}"
  echo "  ╔══════════════════════════════════════════╗"
  echo "  ║      Assessment Sandbox Launcher         ║"
  echo "  ╚══════════════════════════════════════════╝${RESET}"
  echo -e "  Repo:    ${BOLD}$REPO_PATH${RESET}"
  echo -e "  Network: ${BOLD}$NETWORK_MODE${RESET}"

  if [[ "$NETWORK_MODE" != "none" ]]; then
    echo -e "  ${YELLOW}⚠  Network access enabled — be cautious${RESET}"
  fi

  # Pre-flight scan on the host
  preflight_scan

  # Build image if missing or forced
  if [[ "$FORCE_BUILD" == true ]] || ! docker image inspect "$IMAGE_NAME" &>/dev/null; then
    build_image
  else
    echo -e "\n${CYAN}${BOLD}── Using cached image ───────────────────────────────${RESET}"
    echo -e "  ${GREEN}✓ $IMAGE_NAME${RESET} (use -b to rebuild)"
  fi

  echo -e "\n${CYAN}${BOLD}── Launching Container ──────────────────────────────${RESET}"

  # The host repo is mounted read-only and then copied to a writable,
  # container-local dir so installs/tests can run without ever touching
  # the host filesystem. The user starts in that working copy.
  local bootstrap='set -e
WORK="$HOME/work/repo"
mkdir -p "$WORK"
cp -a /sandbox/repo/. "$WORK"/ 2>/dev/null || true
cd "$WORK"'

  # Shared run flags; network and container name are added per-invocation
  local base_args=(
    "--rm"
    "--security-opt" "no-new-privileges:true"
    "--cap-drop" "ALL"
    "--cap-add" "CHOWN"
    "--cap-add" "SETUID"
    "--cap-add" "SETGID"
    "--tmpfs" "/tmp:size=256m,mode=1777"
    "-v" "$REPO_PATH:/sandbox/repo:ro"
    "--user" "sandbox"
  )

  # Run audit first if enabled. Audit tools (npm/pip-audit) need network
  # to reach advisory databases, so this phase always gets a bridge
  # network — it never executes the repo's own code (npm audit and
  # --ignore-scripts both avoid running lifecycle scripts).
  if [[ "$RUN_AUDIT" == true ]]; then
    AUDIT_SCRIPT="$(audit_cmd)"
    if [[ -n "$AUDIT_SCRIPT" ]]; then
      echo -e "  Running dependency audit (network enabled for this step)...\n"
      docker run "${base_args[@]}" \
        --name "assessment-sandbox-$$-audit" \
        --network bridge \
        "$IMAGE_NAME" bash -c "$bootstrap
$AUDIT_SCRIPT" || true
    fi
  fi

  # Launch shell or run command in the writable working copy
  if [[ "$INTERACTIVE" == true ]]; then
    echo -e "\n  ${GREEN}Dropping into sandbox shell. Type 'exit' when done.${RESET}"
    echo -e "  ${YELLOW}Source mounted read-only at /sandbox/repo${RESET}"
    echo -e "  ${YELLOW}Writable working copy at ~/work/repo (you start here)${RESET}\n"
    docker run "${base_args[@]}" \
      --name "assessment-sandbox-$$" \
      --network "$NETWORK_MODE" \
      -it "$IMAGE_NAME" bash -c "$bootstrap
exec bash"
  else
    echo -e "\n  Running: ${BOLD}$CMD${RESET}\n"
    docker run "${base_args[@]}" \
      --name "assessment-sandbox-$$" \
      --network "$NETWORK_MODE" \
      "$IMAGE_NAME" bash -c "$bootstrap
$CMD"
  fi

  echo -e "\n${GREEN}${BOLD}Sandbox exited cleanly.${RESET}"
}

main
