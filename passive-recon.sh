#!/usr/bin/env bash
# =============================================================================
# recon-framework :: passive-recon.sh   (TBHM "Level 1" — OSINT, no target-side probing)
# 3rd-party sources only (crt.sh, subfinder APIs, BBOT passive, wayback, github,
# shodan, whoxy, kaeferjaeger SNI). Nothing is sent to the target's own infra.
#
#   Phases:  scope  passub  archive  cloudsni  osintkeys  consolidate
# =============================================================================
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/lib/common.sh"

usage(){
cat <<EOF
${C_BOLD}passive-recon.sh${C_RESET} — passive/OSINT recon (TBHM level 1)

Usage:
  ./passive-recon.sh -d example.com [options]
  ./passive-recon.sh -l roots.txt   [options]

Options:
  -d <domain>        single root domain
  -l <file>          file of root domains (loops each)
  --only  a,b        run ONLY these phases
  --skip  a,b        skip these phases
  --pause-after <p>  stop after phase <p> (e.g. to do manual GitHub dorking)
  --force            re-run phases even if already marked done
  --fresh            wipe previous state for this target and start over
  --cloud            enable kaeferjaeger cloud-SNI downloads (LARGE, multi-GB)
  -h, --help

Phases: ${C_CYN}scope passub archive cloudsni osintkeys consolidate${C_RESET}
  scope        ASN / IP space / whois / reverse-whois hints (+ manual checklist)
  passub       passive subdomain enum (subfinder, amass -passive, assetfinder,
               crt.sh, github-subdomains, BBOT passive)
  archive      wayback/commoncrawl URLs (gau, waybackurls) + sub/JS extraction
  cloudsni     kaeferjaeger SNI-IP cloud ranges (needs --cloud; large downloads)
  osintkeys    Shodan + Whoxy queries   (only if API keys present)
  consolidate  merge + dedupe everything, write summary
EOF
}

# ---------- args -------------------------------------------------------------
DOMAIN=""; LIST=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) DOMAIN="$2"; shift 2;;
    -l) LIST="$2"; shift 2;;
    --only) ONLY_PHASES="$2"; shift 2;;
    --skip) SKIP_PHASES="$2"; shift 2;;
    --pause-after) PAUSE_AFTER="$2"; shift 2;;
    --force) FORCE=1; shift;;
    --fresh) FRESH=1; shift;;
    --cloud) CLOUD=1; shift;;
    -h|--help) usage; exit 0;;
    *) err "Unknown option: $1"; usage; exit 1;;
  esac
done
[[ -z "$DOMAIN" && -z "$LIST" ]] && { usage; exit 1; }

load_keys

# =============================================================================
p_scope(){
  info "whois + ASN / IP space for $TARGET"
  if have whois; then whois "$TARGET" > "$SCOPE_DIR/whois.txt" 2>/dev/null && good "whois -> scope/whois.txt"; fi

  # asnmap requires a (free) ProjectDiscovery API key, and HANGS without one — so gate it.
  if [[ -n "${PDCP_API_KEY:-}" ]] && need asnmap "go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest"; then
    timeout -k 5 60 asnmap -d "$TARGET" -silent 2>/dev/null | sort -u > "$SCOPE_DIR/asn-cidrs.txt" || true
    good "asnmap -> $(count "$SCOPE_DIR/asn-cidrs.txt") CIDR(s)"
  else
    warn "asnmap skipped (needs PDCP_API_KEY) — use bgp.he.net from scope/MANUAL-OSINT.md"
  fi

  if have amass; then
    info "amass intel (whois graph, max 90s)"
    timeout -k 10 90 amass intel -d "$TARGET" -whois -silent 2>/dev/null | sort -u > "$SCOPE_DIR/amass-intel.txt" || true
    if [[ -s "$SCOPE_DIR/amass-intel.txt" ]]; then good "amass intel -> $(count "$SCOPE_DIR/amass-intel.txt") related root(s)"
    else warn "amass intel: no results / timed out (non-fatal)"; fi
  fi

  cat > "$SCOPE_DIR/MANUAL-OSINT.md" <<MD
# Manual OSINT for $TARGET  (from your XMind "level 1")
- [ ] bgp.he.net — ASNs / netblocks: https://bgp.he.net/dns/$TARGET
- [ ] hackertarget ASN lookup
- [ ] Acquisitions / investments: Crunchbase, Wikipedia
- [ ] Aleph (OCCRP) corporate records: https://aleph.occrp.org
- [ ] BuiltWith (ad/analytics relationships): https://builtwith.com/$TARGET
- [ ] Whoxy reverse-whois (same registrant org) — add WHOXY_KEY to automate
- [ ] GitHub dorking (run while the active scan is going): org repos, leaked keys
MD
  good "Scope manual checklist -> scope/MANUAL-OSINT.md"
  return 0
}

p_passub(){
  local out="$SUBS_DIR/passive.txt"; : > "$out.tmp"

  if need subfinder; then info "subfinder (all sources)"; subfinder -d "$TARGET" -all -silent 2>/dev/null >> "$out.tmp" || true; fi
  if have amass; then info "amass enum -passive"; timeout 600 amass enum -passive -d "$TARGET" -silent 2>/dev/null >> "$out.tmp" || true; fi
  if have assetfinder; then info "assetfinder"; assetfinder --subs-only "$TARGET" 2>/dev/null >> "$out.tmp" || true; fi
  info "crt.sh (certificate transparency)"
  curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' >> "$out.tmp" || true

  if [[ -n "${GITHUB_TOKEN:-}" ]] && need github-subdomains "go install github.com/gwen001/github-subdomains@latest"; then
    info "github-subdomains"; github-subdomains -t "$GITHUB_TOKEN" -d "$TARGET" 2>/dev/null >> "$out.tmp" || true
  elif [[ -z "${GITHUB_TOKEN:-}" ]]; then warn "GITHUB_TOKEN not set — skipping github-subdomains"; fi

  # O1: BBOT passive subdomain-enum (large multi-source engine)
  if need bbot "pipx install bbot"; then
    info "BBOT passive subdomain-enum (capped 15m)"
    rm -rf "$SUBS_DIR/bbot" 2>/dev/null
    timeout -k 20 900 bbot -t "$TARGET" -p subdomain-enum -rf passive -y --silent -o "$SUBS_DIR/bbot" -n scan 2>/dev/null || true
    [[ -f "$SUBS_DIR/bbot/scan/subdomains.txt" ]] && cat "$SUBS_DIR/bbot/scan/subdomains.txt" >> "$out.tmp"
    find "$SUBS_DIR/bbot" -name 'output.txt' -exec grep -hE '\[DNS_NAME\]' {} + 2>/dev/null | awk '{print $2}' >> "$out.tmp" || true
    good "BBOT done"
  fi

  grep -iE "(^|\.)${TARGET//./\\.}$" "$out.tmp" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u > "$out"
  rm -f "$out.tmp"
  good "Passive subdomains: $(count "$out") -> subdomains/passive.txt"
  return 0
}

p_archive(){
  local urls="$URLS_DIR/archive.txt"; : > "$urls.tmp"
  if need gau "go install github.com/lc/gau/v2/cmd/gau@latest"; then info "gau"; echo "$TARGET" | gau --subs --threads 5 2>/dev/null >> "$urls.tmp" || true; fi
  if need waybackurls "go install github.com/tomnomnom/waybackurls@latest"; then info "waybackurls"; echo "$TARGET" | waybackurls 2>/dev/null >> "$urls.tmp" || true; fi
  sort -u "$urls.tmp" > "$urls" 2>/dev/null; rm -f "$urls.tmp"
  good "Archived URLs: $(count "$urls") -> urls/archive.txt"
  if [[ -s "$urls" ]]; then
    if have unfurl; then unfurl -u domains < "$urls" 2>/dev/null | tr '[:upper:]' '[:lower:]' | grep -iE "(^|\.)${TARGET//./\\.}$" | sort -u > "$SUBS_DIR/from-archive.txt"
    else sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s#:.*$##' "$urls" | tr '[:upper:]' '[:lower:]' | grep -iE "(^|\.)${TARGET//./\\.}$" | sort -u > "$SUBS_DIR/from-archive.txt"; fi
    good "Subdomains from archive: $(count "$SUBS_DIR/from-archive.txt")"
    grep -iE '\.js(\?|$)' "$urls" | sort -u > "$URLS_DIR/js.txt" 2>/dev/null
    grep -E '\?[^=]+=' "$urls" | sort -u > "$URLS_DIR/params.txt" 2>/dev/null
    good "JS files: $(count "$URLS_DIR/js.txt")   URLs with params: $(count "$URLS_DIR/params.txt")"
  fi
  return 0
}

p_cloudsni(){
  # O2: kaeferjaeger.gay SNI-IP cloud ranges — find cloud assets whose TLS SNI matches the target
  if [[ "${CLOUD:-0}" != "1" ]]; then
    warn "cloud-SNI (kaeferjaeger) skipped — multi-GB downloads. Enable with --cloud."
    return 0
  fi
  local base="https://kaeferjaeger.gay/sni-ip-ranges"
  local cache="$WORDLIST_DIR/kaeferjaeger"; mkdir -p "$cache"
  local out="$SCOPE_DIR/cloud-sni.txt"; : > "$out"
  local hits="$SUBS_DIR/from-cloudsni.txt"; : > "$hits"
  for p in amazon digitalocean google microsoft oracle; do
    local f="$cache/$p.txt"
    if [[ ! -s "$f" || "${REFRESH_CLOUD:-0}" == "1" ]]; then
      info "Fetching kaeferjaeger SNI ranges: $p (large; cached after first run)"
      curl -s --max-time 600 "$base/$p/ipv4_merged_sni.txt" -o "$f" || warn "fetch failed: $p"
    fi
    [[ -s "$f" ]] && grep -iF ".$TARGET" "$f" 2>/dev/null >> "$out"
  done
  if [[ -s "$out" ]]; then
    grep -oiE "[a-z0-9._-]+\.${TARGET//./\\.}" "$out" | tr '[:upper:]' '[:lower:]' | sort -u > "$hits"
    grep -oE "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" "$out" | sort -u > "$SCOPE_DIR/cloud-ips.txt"
    good "Cloud SNI: $(count "$hits") host(s), $(count "$SCOPE_DIR/cloud-ips.txt") IP(s) -> scope/cloud-sni.txt"
  else
    warn "No kaeferjaeger SNI matches (or downloads unavailable)."
  fi
  return 0
}

p_osintkeys(){
  if [[ -n "${SHODAN_API_KEY:-}" ]] && have shodan; then
    info "Shodan domain lookup"; shodan init "$SHODAN_API_KEY" >/dev/null 2>&1
    shodan domain "$TARGET" 2>/dev/null > "$SCOPE_DIR/shodan-domain.txt" || true
    [[ -s "$SCOPE_DIR/shodan-domain.txt" ]] && good "shodan -> scope/shodan-domain.txt"
  else warn "Shodan skipped (need SHODAN_API_KEY + 'pip install shodan')"; fi
  if [[ -n "${WHOXY_KEY:-}" ]]; then
    info "Whoxy reverse-whois"
    curl -s "https://api.whoxy.com/?key=${WHOXY_KEY}&reverse=whois&domain=${TARGET}&mode=micro" | jq -r '.search_result[]?.domain_name' 2>/dev/null | sort -u > "$SCOPE_DIR/whoxy-related-domains.txt" || true
    good "Whoxy -> $(count "$SCOPE_DIR/whoxy-related-domains.txt") related domain(s)"
  else warn "Whoxy skipped (need WHOXY_KEY)"; fi
  return 0
}

p_consolidate(){
  merge_unique "$SUBS_DIR/all-passive.txt" "$SUBS_DIR/passive.txt" "$SUBS_DIR/from-archive.txt" "$SUBS_DIR/from-cloudsni.txt"
  good "ALL passive subdomains: $(count "$SUBS_DIR/all-passive.txt") -> subdomains/all-passive.txt"
  print_summary
  return 0
}

print_summary(){
  local f="$WORKSPACE/SUMMARY-passive.txt"
  {
    echo "===== PASSIVE RECON SUMMARY :: $TARGET :: $(date) ====="
    echo "ASN CIDRs            : $(count "$SCOPE_DIR/asn-cidrs.txt")"
    echo "Passive subdomains   : $(count "$SUBS_DIR/passive.txt")"
    echo "Subs from archive    : $(count "$SUBS_DIR/from-archive.txt")"
    echo "Subs from cloud-SNI  : $(count "$SUBS_DIR/from-cloudsni.txt")"
    echo "ALL unique subs      : $(count "$SUBS_DIR/all-passive.txt")"
    echo "Archived URLs        : $(count "$URLS_DIR/archive.txt")"
    echo "JS files             : $(count "$URLS_DIR/js.txt")"
    echo "URLs with params     : $(count "$URLS_DIR/params.txt")"
    echo "Whoxy related domains: $(count "$SCOPE_DIR/whoxy-related-domains.txt")"
    echo
    echo "Next: feed subdomains/all-passive.txt to ./active-recon.sh -l <that file> or -d $TARGET"
  } | tee "$f"
}

# =============================================================================
run_one(){
  init_workspace "$1"
  banner "PASSIVE · $1"
  run_phase scope       "Scope / ASN / IP space"          p_scope
  run_phase passub      "Passive subdomain enumeration"   p_passub
  run_phase archive     "Archived URLs + extraction"      p_archive
  run_phase cloudsni    "Cloud SNI-IP ranges (kaeferjaeger)" p_cloudsni
  run_phase osintkeys   "Shodan / Whoxy (keyed)"          p_osintkeys
  run_phase consolidate "Consolidate + summary"           p_consolidate
  good "Passive recon finished for $1"
}

if [[ -n "$LIST" ]]; then
  [[ -f "$LIST" ]] || { err "List not found: $LIST"; exit 1; }
  while read -r d; do [[ -n "$d" ]] && run_one "$d"; done < "$LIST"
else
  run_one "$DOMAIN"
fi
