#!/usr/bin/env bash
# =============================================================================
# recon-framework :: setup.sh
# Installs everything that does NOT need root (go install / pip --user / git),
# fetches resolvers + wordlists, builds tool configs from your API keys, and
# prints the ONE sudo/apt command for you to run yourself.
# =============================================================================
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/lib/common.sh"

banner "SETUP"
export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"

# ---------- 0. persist PATH for fish (your default) + bash -------------------
info "Ensuring ~/go/bin and ~/.local/bin are on PATH (fish + bash)"
mkdir -p "$HOME/.config/fish"
grep -q 'go/bin' "$HOME/.config/fish/config.fish" 2>/dev/null || \
  echo 'set -gx PATH $HOME/go/bin $HOME/.local/bin $PATH' >> "$HOME/.config/fish/config.fish"
grep -q 'go/bin' "$HOME/.bashrc" 2>/dev/null || \
  echo 'export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"

# ---------- 1. Go tools (no root) -------------------------------------------
go_install(){ # go_install <binary> <module@ver>
  if have "$1"; then good "have $1"; return; fi
  info "go install $1"
  GO111MODULE=on go install "$2" 2>&1 | tail -1 || warn "failed: $1 (install Go toolchain / check network)"
}
if have go; then
  go_install asnmap          github.com/projectdiscovery/asnmap/cmd/asnmap@latest
  go_install dnsx            github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  go_install naabu           github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  go_install nuclei          github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  go_install httpx           github.com/projectdiscovery/httpx/cmd/httpx@latest
  go_install katana          github.com/projectdiscovery/katana/cmd/katana@latest
  go_install shuffledns      github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
  go_install mapcidr         github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
  go_install tlsx            github.com/projectdiscovery/tlsx/cmd/tlsx@latest
  go_install notify          github.com/projectdiscovery/notify/cmd/notify@latest
  go_install gau             github.com/lc/gau/v2/cmd/gau@latest
  go_install waybackurls     github.com/tomnomnom/waybackurls@latest
  go_install unfurl          github.com/tomnomnom/unfurl@latest
  go_install qsreplace       github.com/tomnomnom/qsreplace@latest
  go_install anew            github.com/tomnomnom/anew@latest
  go_install gotator         github.com/Josue87/gotator@latest
  go_install puredns         github.com/d3mondev/puredns/v2@latest
  go_install gowitness       github.com/sensepost/gowitness@latest
  go_install subzy           github.com/PentestPad/subzy@latest
  go_install github-subdomains github.com/gwen001/github-subdomains@latest
  go_install shosubgo        github.com/incogbyte/shosubgo@latest
  go_install gospider        github.com/jaeles-project/gospider@latest
  go_install hakrawler       github.com/hakluke/hakrawler@latest
else
  err "Go not found — install golang first (sudo apt install golang-go)."
fi

# ---------- 2. Python tools (no root) ---------------------------------------
PIP="pip install --user --break-system-packages -q"
info "pip tools (shodan, dnsgen, py-altdns, mmh3)"
$PIP shodan dnsgen py-altdns mmh3 requests 2>/dev/null || warn "pip step had issues (PEP668) — see notes"
info "dnsvalidator (from git — not on PyPI)"
$PIP "git+https://github.com/vortexau/dnsvalidator" 2>/dev/null; have dnsvalidator && good "dnsvalidator installed"
info "BBOT via pipx"
$PIP pipx 2>/dev/null; python3 -m pipx install bbot 2>/dev/null || warn "bbot install issue (retry: pipx install bbot)"

# ---------- 3. Git tools into ~/tools ---------------------------------------
mkdir -p "$HOME/tools"
gitget(){ # gitget <dir> <url>
  if [[ -d "$HOME/tools/$1" ]]; then good "have $1"; else
    info "git clone $1"; git clone -q "$2" "$HOME/tools/$1" || warn "clone failed: $1"
  fi
}
gitget FavFreak       https://github.com/devanshbatham/FavFreak
gitget cloud_enum     https://github.com/initstring/cloud_enum
gitget Subdomainizer  https://github.com/nsonaniya2010/SubDomainizer
gitget OneListForAll  https://github.com/six2dez/OneListForAll
gitget subscraper     https://github.com/m8sec/subscraper
gitget Interlace      https://github.com/codingo/Interlace
for r in FavFreak Subdomainizer subscraper Interlace; do
  [[ -f "$HOME/tools/$r/requirements.txt" ]] && $PIP -r "$HOME/tools/$r/requirements.txt" 2>/dev/null
done
# Interlace exposes an 'interlace' command when pip-installed
[[ -d "$HOME/tools/Interlace" ]] && $PIP "$HOME/tools/Interlace" 2>/dev/null; have interlace && good "interlace installed"

# ---------- 4. Resolvers + wordlists ----------------------------------------
mkdir -p "$WORDLIST_DIR"
if [[ ! -s "$WORDLIST_DIR/resolvers.txt" ]]; then
  info "Fetching public DNS resolvers (trickest, ~ thousands)"
  curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
    -o "$WORDLIST_DIR/resolvers.txt" || warn "resolvers fetch failed"
fi
if [[ ! -s "$WORDLIST_DIR/resolvers-trusted.txt" ]]; then
  info "Fetching trusted DNS resolvers (for puredns validation pass)"
  curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \
    -o "$WORDLIST_DIR/resolvers-trusted.txt" 2>/dev/null
  [[ -s "$WORDLIST_DIR/resolvers-trusted.txt" ]] || printf '8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n208.67.222.222\n' > "$WORDLIST_DIR/resolvers-trusted.txt"
fi
good "resolvers: $(count "$WORDLIST_DIR/resolvers.txt") (big) + $(count "$WORDLIST_DIR/resolvers-trusted.txt") (trusted)"
info "Regenerate a freshly-validated resolver list any time with: ./update-resolvers.sh"
# point content wordlist at OneListForAll if SecLists not yet installed
if [[ ! -s "$WORDLIST_DIR/content.txt" ]]; then
  if [[ -s "$HOME/tools/OneListForAll/onelistforallmicro.txt" ]]; then
    ln -sf "$HOME/tools/OneListForAll/onelistforallmicro.txt" "$WORDLIST_DIR/content.txt"
  fi
fi

# ---------- 5. nuclei templates ---------------------------------------------
have nuclei && { info "Updating nuclei templates"; nuclei -update-templates -silent 2>/dev/null || true; }

# ---------- 6. subfinder provider config from keys.env ----------------------
if [[ -f "$CONFIG_DIR/keys.env" ]]; then
  set -a; source "$CONFIG_DIR/keys.env"; set +a
  mkdir -p "$HOME/.config/subfinder"
  cfg="$HOME/.config/subfinder/provider-config.yaml"
  info "Writing subfinder provider config from your keys"
  : > "$cfg"
  [[ -n "${VIRUSTOTAL_KEY:-}" ]]      && echo "virustotal: [\"$VIRUSTOTAL_KEY\"]"            >> "$cfg"
  [[ -n "${SECURITYTRAILS_KEY:-}" ]]  && echo "securitytrails: [\"$SECURITYTRAILS_KEY\"]"    >> "$cfg"
  [[ -n "${SHODAN_API_KEY:-}" ]]      && echo "shodan: [\"$SHODAN_API_KEY\"]"                >> "$cfg"
  [[ -n "${GITHUB_TOKEN:-}" ]]        && echo "github: [\"$GITHUB_TOKEN\"]"                   >> "$cfg"
  [[ -n "${CHAOS_KEY:-}" ]]           && echo "chaos: [\"$CHAOS_KEY\"]"                       >> "$cfg"
  [[ -n "${BINARYEDGE_KEY:-}" ]]      && echo "binaryedge: [\"$BINARYEDGE_KEY\"]"             >> "$cfg"
  [[ -n "${NETLAS_KEY:-}" ]]          && echo "netlas: [\"$NETLAS_KEY\"]"                     >> "$cfg"
  [[ -n "${CENSYS_API_ID:-}" && -n "${CENSYS_API_SECRET:-}" ]] && echo "censys: [\"$CENSYS_API_ID:$CENSYS_API_SECRET\"]" >> "$cfg"
  [[ -n "${PDCP_API_KEY:-}" ]] && { have asnmap && asnmap -auth <<<"$PDCP_API_KEY" >/dev/null 2>&1; }
  [[ -n "${SHODAN_API_KEY:-}" ]] && { have shodan && shodan init "$SHODAN_API_KEY" >/dev/null 2>&1; }
  good "subfinder config written ($(count "$cfg") providers)"
else
  warn "No config/keys.env yet — copy config/keys.env.example, fill keys, re-run setup.sh"
fi

chmod +x "$HERE"/*.sh 2>/dev/null

# ---------- 7. the one sudo step --------------------------------------------
echo
echo "${C_BOLD}${C_YEL}================= RUN THIS YOURSELF (needs sudo) =================${C_RESET}"
cat <<'SUDO'
sudo apt update && sudo apt install -y \
    seclists massdns masscan nikto whatweb wafw00f gobuster \
    feroxbuster whois dnsutils golang-go libpcap-dev
SUDO
echo "${C_BOLD}${C_YEL}==================================================================${C_RESET}"
echo
good "Non-root setup complete. Installed binaries are in ~/go/bin and ~/.local/bin."
info "Open a new shell (or: source ~/.bashrc) so PATH updates take effect."
