#!/usr/bin/env bash
# One-time setup. Safe to re-run.
#   ./setup.sh            link the skill so `/secure-review` works in Claude Code
#   ./setup.sh --schedule also run scan.py weekly, Mondays 09:00 (macOS: launchd, Linux: cron)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

# ---- preflight: offer to install git/python3 if either is missing ----

ask_tty() {  # prints y or n; n (no prompt shown) when there is no terminal to ask on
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
    echo "[setup] need root to install packages, and sudo is not available" >&2
    return 1
  fi
}

install_required() {  # install_required git python3 ...  (only the ones actually missing)
  local os mgr t pkgs=()
  os="$(uname)"
  if [ "$os" != "Darwin" ]; then
    mgr="$(linux_pkg_mgr)" || {
      echo "[setup] no supported package manager found (apt-get/dnf/yum/pacman/zypper/apk);" \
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
      echo "[setup] Homebrew is not installed; install it from https://brew.sh, then re-run this command" >&2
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
  echo "[setup] required but not installed: ${missing[*]}" >&2
  if [ "$(ask_tty "Install ${missing[*]} now? [y/N] ")" = "y" ]; then
    install_required "${missing[@]}" || { echo "[setup] install failed; install manually and re-run" >&2; exit 1; }
    still=()
    for t in "${missing[@]}"; do command -v "$t" >/dev/null 2>&1 || still+=("$t"); done
    [ "${#still[@]}" -eq 0 ] || { echo "[setup] still missing after install: ${still[*]}" >&2; exit 1; }
    echo "[setup] installed: ${missing[*]}" >&2
  else
    echo "[setup] cannot continue without: ${missing[*]}" >&2
    exit 1
  fi
fi

python3 "$HERE/scan.py" --selftest

mkdir -p "$HOME/.claude/skills"
ln -sfn "$HERE/skill/secure-review" "$HOME/.claude/skills/secure-review"
echo "skill linked: ~/.claude/skills/secure-review"

if [ "${1:-}" = "--schedule" ]; then
  mkdir -p "$HERE/logs"
  if [ "$(uname)" = "Darwin" ]; then
    PLIST="$HOME/Library/LaunchAgents/com.securityscan.weekly.plist"
    cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.securityscan.weekly</string>
  <key>ProgramArguments</key><array><string>$(command -v python3)</string><string>$HERE/scan.py</string></array>
  <key>WorkingDirectory</key><string>$HERE</string>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>$(dirname "$(command -v claude 2>/dev/null || echo /usr/bin/claude)"):/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>StartCalendarInterval</key><dict><key>Weekday</key><integer>1</integer><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>$HERE/logs/scan.log</string>
  <key>StandardErrorPath</key><string>$HERE/logs/scan.log</string>
</dict></plist>
EOF
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load "$PLIST"
    echo "scheduled weekly (Mon 09:00) via launchd. Edit roots/exclude in config.json."
  else
    command -v crontab >/dev/null || { echo "--schedule needs cron on Linux; install it (e.g. apt install cron) and retry"; exit 1; }
    MARK="# security-scan weekly (setup.sh --schedule)"
    CLAUDE_DIR="$(dirname "$(command -v claude 2>/dev/null || echo /usr/bin/claude)")"
    LINE="0 9 * * 1 cd \"$HERE\" && PATH=\"$CLAUDE_DIR:/usr/local/bin:/usr/bin:/bin\" \"$(command -v python3)\" scan.py >> \"$HERE/logs/scan.log\" 2>&1 $MARK"
    (crontab -l 2>/dev/null | grep -vF "$MARK"; printf '%s\n' "$LINE") | crontab -
    echo "scheduled weekly (Mon 09:00) via cron. Edit roots/exclude in config.json."
  fi
fi
