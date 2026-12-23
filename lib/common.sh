#!/usr/bin/env bash
# =============================================================================
# recon-framework :: lib/common.sh
# Shared engine sourced by passive-recon.sh and active-recon.sh
#   - logging / colors
#   - API-key config loading
#   - workspace + resumable phase runner (skip / only / pause / resume)
#   - per-item checkpointing for long loops (content discovery, nuclei)
# =============================================================================

set -o pipefail

# ---------- make sure Go / pip tool dirs are on PATH (Kali bash misses these) -
export PATH="$HOME/go/bin:$HOME/.local/bin:/usr/local/bin:$PATH"

FRAMEWORK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_DIR="$FRAMEWORK_DIR/config"
WORDLIST_DIR="$FRAMEWORK_DIR/wordlists"

# ---------- colors -----------------------------------------------------------
if [[ -t 1 ]]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[34m'; C_CYN=$'\e[36m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_CYN=""
fi

log()   { echo "${C_DIM}[$(date +%H:%M:%S)]${C_RESET} $*"; }
info()  { echo "${C_BLU}[*]${C_RESET} $*"; }
good()  { echo "${C_GRN}[+]${C_RESET} $*"; }
warn()  { echo "${C_YEL}[!]${C_RESET} $*"; }
err()   { echo "${C_RED}[-]${C_RESET} $*" >&2; }
phase_banner(){ echo; echo "${C_BOLD}${C_CYN}======== $* ========${C_RESET}"; }

banner(){
  echo "${C_CYN}${C_BOLD}"
  echo "   ┌─────────────────────────────────────────────┐"
  printf "   │  recon-framework  ·  %-24s │\n" "$1"
  echo "   └─────────────────────────────────────────────┘"
  echo "${C_RESET}"
}

# ---------- API keys ---------------------------------------------------------
load_keys(){
  local f="$CONFIG_DIR/keys.env"
  if [[ -f "$f" ]]; then
    set -a; # shellcheck disable=SC1090
    source "$f"; set +a
    good "Loaded API keys from config/keys.env"
  else
    warn "No config/keys.env found — copy config/keys.env.example and fill it in."
    warn "Continuing with public/keyless sources only."
  fi
}

# ---------- tool helpers -----------------------------------------------------
have(){ command -v "$1" >/dev/null 2>&1; }

# need <tool> [install-hint]  -> 0 if present, else warn + return 1
need(){
  if have "$1"; then return 0; fi
  warn "'${C_BOLD}$1${C_RESET}' not installed — skipping. Install: ${2:-run ./setup.sh}"
  return 1
}

# ---------- workspace --------------------------------------------------------
init_workspace(){
  TARGET="$1"
  WORKSPACE="${RECON_HOME:-$HOME/recon}/$TARGET"
  STATE_DIR="$WORKSPACE/.state"
  SCOPE_DIR="$WORKSPACE/scope"
  SUBS_DIR="$WORKSPACE/subdomains"
  WEB_DIR="$WORKSPACE/web"
  URLS_DIR="$WORKSPACE/urls"
  PORTS_DIR="$WORKSPACE/ports"
  CONTENT_DIR="$WORKSPACE/content"
  SHOTS_DIR="$WORKSPACE/screenshots"
  VULN_DIR="$WORKSPACE/vulns"
  LOG_DIR="$WORKSPACE/logs"
  mkdir -p "$STATE_DIR" "$SCOPE_DIR" "$SUBS_DIR" "$WEB_DIR" "$URLS_DIR" \
           "$PORTS_DIR" "$CONTENT_DIR" "$SHOTS_DIR" "$VULN_DIR" "$LOG_DIR"
  if [[ "${FRESH:-0}" == "1" ]]; then
    warn "--fresh: clearing previous phase state for $TARGET"
    rm -f "$STATE_DIR"/*.done "$STATE_DIR"/items_* 2>/dev/null
  fi
  good "Workspace: $WORKSPACE"
}

# ---------- resumable phase runner ------------------------------------------
# run_phase <id> "<Title>" <function_name>
run_phase(){
  local id="$1" title="$2" fn="$3"
  if [[ -n "${ONLY_PHASES:-}" && ",$ONLY_PHASES," != *",$id,"* ]]; then return 0; fi
  if [[ -n "${SKIP_PHASES:-}" && ",$SKIP_PHASES," == *",$id,"* ]]; then
    warn "Skipping '$id' ($title)  [--skip]"; return 0
  fi
  if [[ -f "$STATE_DIR/$id.done" && "${FORCE:-0}" != "1" ]]; then
    good "'$id' ($title) already complete — skipping (use --force to redo)"; return 0
  fi
  phase_banner "$id · $title"
  local start; start=$(date +%s)
  if "$fn"; then
    touch "$STATE_DIR/$id.done"
    good "'$id' complete in $(( $(date +%s) - start ))s"
  else
    err "'$id' hit an error — NOT marked done; re-run to retry this phase only"
  fi
  if [[ -n "${PAUSE_AFTER:-}" && "$PAUSE_AFTER" == "$id" ]]; then
    warn "Paused after '$id' as requested. Re-run the command (drop --pause-after) to continue."
    print_summary 2>/dev/null || true
    exit 0
  fi
}

# ---------- per-item checkpoint (long loops: content discovery, nuclei) ------
_itemfile(){ echo "$STATE_DIR/items_$1.done"; }
item_done(){ grep -qxF "$2" "$(_itemfile "$1")" 2>/dev/null; }
mark_item(){ echo "$2" >> "$(_itemfile "$1")"; }

# ---------- graceful pause (Ctrl-C) -----------------------------------------
on_int(){
  echo
  warn "Interrupted — progress is saved."
  warn "Re-run the EXACT same command to resume from the last finished step/host."
  exit 130
}
trap on_int INT

# ---------- misc helpers -----------------------------------------------------
# merge_unique <outfile> <infile...>
merge_unique(){ local out="$1"; shift; cat "$@" 2>/dev/null | sed '/^[[:space:]]*$/d' | sort -u > "$out"; }
count(){ [[ -f "$1" ]] && wc -l < "$1" | tr -d ' ' || echo 0; }

# ---------- resolvers (shared by dnsbrute / permute / vhost) -----------------
RESOLVERS="$WORDLIST_DIR/resolvers.txt"
RESOLVERS_TRUSTED="$WORDLIST_DIR/resolvers-trusted.txt"

# Build a vhost keyword wordlist from discovered hostnames' own labels, so
# Host-header fuzzing covers names unique to THIS target (not just generic lists).
keyword_wordlist(){ # keyword_wordlist <subs-file> <out>
  awk -F. '{for(i=1;i<=NF;i++) if(length($i)>0) print tolower($i)}' "$1" 2>/dev/null \
    | grep -vE '^(gov|com|net|org|edu|co|uk|www|[0-9]+)$' | sort -u > "$2"
}
