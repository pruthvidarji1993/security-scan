#!/usr/bin/env bash
# Security-scan one project. Usage: run.sh [project-path] [--no-open] [--no-ai] [--full]   (default path: current directory)
# Works from a clone of this repo, or copied/downloaded on its own: if scan.py is not
# next to this script it clones the repo to $SECURITY_SCAN_HOME (default ~/.cache/security-scan)
# and updates it on each run.
set -euo pipefail
REPO="https://github.com/pruthvidarji1993/security-scan.git"
DIR="${SECURITY_SCAN_HOME:-$HOME/.cache/security-scan}"
SELF="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" 2>/dev/null && pwd || true)"

# ---- preflight: offer to install anything required that's missing, before touching git/python3 ----

ask_tty() {  # prints y or n; n (no prompt shown) when there is no terminal to ask on (cron, CI, pipes)
  local reply=""
  { printf '%s' "$1" > /dev/tty && read -r reply < /dev/tty; } 2>/dev/null || reply=""
  case "$reply" in [yY]|[yY][eE][sS]) echo y ;; *) echo n ;; esac
}

linux_pkg_mgr() {
  for m in apt-get dnf yum pacman zypper apk; do
    command -v "$m" >/dev/null 2>&1 && { echo "$m"; return 0; }
  done
  return 1
}

as_root() {  # runs a command as root: direct if already root, else sudo (its own password prompt, if any)
  if [ "$(id -u)" = "0" ]; then "$@"
  elif command -v sudo >/dev/null 2>&1; then sudo "$@"
  else
    echo "[security-scan] need root to install packages, and sudo is not available" >&2
    return 1
  fi
}

install_required() {  # install_required git python3 ...  (only the ones actually missing)
  local os mgr t pkgs=()
  os="$(uname)"
  if [ "$os" != "Darwin" ]; then
    mgr="$(linux_pkg_mgr)" || {
      echo "[security-scan] no supported package manager found (apt-get/dnf/yum/pacman/zypper/apk);" \
           "install manually: $*" >&2
      return 1
    }
  fi
  for t in "$@"; do
    if [ "$os" != "Darwin" ] && [ "$mgr" = "pacman" ] && [ "$t" = "python3" ]; then pkgs+=("python")
    else pkgs+=("$t"); fi
  done
  if [ "$os" = "Darwin" ]; then
    command -v brew >/dev/null 2>&1 || {
      echo "[security-scan] Homebrew is not installed; install it from https://brew.sh, then re-run this command" >&2
      return 1
    }
    brew install "${pkgs[@]}"
  else
    case "$mgr" in
      apt-get) as_root apt-get update -qq && as_root apt-get install -y "${pkgs[@]}" ;;
      dnf)     as_root dnf install -y "${pkgs[@]}" ;;
      yum)     as_root yum install -y "${pkgs[@]}" ;;
      pacman)  as_root pacman -Sy --noconfirm "${pkgs[@]}" ;;
      zypper)  as_root zypper --non-interactive install "${pkgs[@]}" ;;
      apk)     as_root apk add --no-cache "${pkgs[@]}" ;;
    esac
  fi
}

missing=()
command -v git >/dev/null 2>&1 || missing+=("git")
command -v python3 >/dev/null 2>&1 || missing+=("python3")
if [ "${#missing[@]}" -gt 0 ]; then
  echo "[security-scan] required but not installed: ${missing[*]}" >&2
  if [ "$(ask_tty "Install ${missing[*]} now? [y/N] ")" = "y" ]; then
    install_required "${missing[@]}" || { echo "[security-scan] install failed; install manually and re-run" >&2; exit 1; }
    still=()
    for t in "${missing[@]}"; do command -v "$t" >/dev/null 2>&1 || still+=("$t"); done
    [ "${#still[@]}" -eq 0 ] || { echo "[security-scan] still missing after install: ${still[*]}" >&2; exit 1; }
    echo "[security-scan] installed: ${missing[*]}" >&2
  else
    echo "[security-scan] cannot continue without: ${missing[*]}" >&2
    exit 1
  fi
fi

if ! command -v claude >/dev/null 2>&1; then
  echo "[security-scan] the \`claude\` CLI is not installed; without it you still get the free scanners," \
       "just not the AI code review" >&2
  if [ "$(ask_tty "Install the claude CLI now (npm install -g @anthropic-ai/claude-code)? [y/N] ")" = "y" ]; then
    if command -v npm >/dev/null 2>&1; then
      if npm install -g @anthropic-ai/claude-code || as_root npm install -g @anthropic-ai/claude-code; then
        echo "[security-scan] claude installed; run \`claude\` once to log in before the AI review can run" >&2
      else
        echo "[security-scan] claude install failed; continuing with scanners only" >&2
      fi
    else
      echo "[security-scan] npm (Node.js) not found; install Node.js 18+, then:" \
           "npm install -g @anthropic-ai/claude-code. Continuing with scanners only." >&2
    fi
  fi
fi

echo "[security-scan] preparing (fetching the latest version)..." >&2
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$SELF/scan.py" ] && [ -d "$SELF/skill" ]; then
  DIR="$SELF"
elif [ -d "$DIR/.git" ]; then
  git -C "$DIR" pull -q --ff-only || echo "warning: could not update $DIR, using the existing copy" >&2
else
  git clone -q --depth 1 "$REPO" "$DIR"
fi

# run.sh always scans one project: add "." when only flags (e.g. --no-open) are given,
# so it can never fall through to the scheduled scan of every configured repo.
args=("$@"); has_path=0; value=0
for a in "$@"; do
  if [ "$value" = 1 ]; then value=0; continue; fi   # the value of the option before it, not a path
  case "$a" in --model|--types|--focus|--speed|--branch|--fail-on) value=1 ;; -*) ;; *) has_path=1 ;; esac
done
[ "$has_path" = 1 ] || args+=(.)
exec python3 "$DIR/scan.py" "${args[@]}"
