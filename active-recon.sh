#!/usr/bin/env bash
# =============================================================================
# recon-framework :: active-recon.sh   (TBHM "Level 1/2" — touches the target)
#
# Resolution, DNS brute, permutations (gotator/dnsgen/altdns), extra enum
# (subscraper + SubDomainizer), vhost discovery, probing, port scan, crawling
# (katana/gospider/hakrawler), favicon (httpx + FavFreak), tech-aware content
# discovery, screenshots, takeover checks, nuclei.
#
# Long phases (dnsbrute, permute, moreenum, vhost, portscan, content, nuclei)
# are resumable: Ctrl-C to pause -> re-run the same command to continue.
#
#   !!! Only run against assets you are explicitly authorized to test. !!!
# =============================================================================
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/lib/common.sh"

usage(){
cat <<EOF
${C_BOLD}active-recon.sh${C_RESET} — active recon (TBHM level 1/2). AUTHORIZED TARGETS ONLY.

Usage:
  ./active-recon.sh -d example.com [options]
  ./active-recon.sh -l subdomains.txt [options]

Options:
  -d <domain>        root domain (pulls subdomains/all-passive.txt if present)
  -l <file>          explicit host/subdomain list to work from
  --only  a,b        run ONLY these phases
  --skip  a,b        skip these phases  (e.g. --skip dnsbrute,content)
  --pause-after <p>  stop cleanly after phase <p>
  --force            re-run phases even if marked done
  --fresh            wipe state for this target
  --ports <spec>     naabu ports (default top-1000; "full" or "80,443,8080")
  --rate  <n>        naabu rate (default 1000)
  --wordlist <file>  force one content-discovery wordlist (overrides tech-aware)
  --yes              don't prompt before long phases (good for background runs)
  -h, --help

Phases: ${C_CYN}resolve dnsbrute permute probe moreenum vhost favicon portscan crawl content screens takeover nuclei report${C_RESET}
  dnsbrute   puredns brute (big+trusted resolvers) + DNS-recursion check
  permute    gotator/dnsgen + altdns permutations, resolved
  moreenum   subscraper (recursive) + SubDomainizer (JS subs/secrets)
  vhost      Host-header fuzzing with target-keyword list + SecLists
  crawl      katana + gospider + hakrawler + archive, LinkFinder on JS
  favicon    httpx favicon hashes + FavFreak grouping (Shodan pivots)
  content    tech-aware ffuf (IIS/.NET, PHP, Java, API, generic)
EOF
}

# ---------- args -------------------------------------------------------------
DOMAIN=""; LIST=""; PORTS="top1000"; RATE=1000; WL=""; ASSUME_YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) DOMAIN="$2"; shift 2;;
    -l) LIST="$2"; shift 2;;
    --only) ONLY_PHASES="$2"; shift 2;;
    --skip) SKIP_PHASES="$2"; shift 2;;
    --pause-after) PAUSE_AFTER="$2"; shift 2;;
    --force) FORCE=1; shift;;
    --fresh) FRESH=1; shift;;
    --ports) PORTS="$2"; shift 2;;
    --rate) RATE="$2"; shift 2;;
    --wordlist) WL="$2"; shift 2;;
    --yes) ASSUME_YES=1; shift;;
    -h|--help) usage; exit 0;;
    *) err "Unknown option: $1"; usage; exit 1;;
  esac
done
[[ -z "$DOMAIN" && -z "$LIST" ]] && { usage; exit 1; }

load_keys

HTTPX="httpx"; have httpx-toolkit && ! have httpx && HTTPX="httpx-toolkit"

# puredns resolver flags: big list for brute, trusted list for validation
RES_FLAGS=(-r "$RESOLVERS")
[[ -s "$RESOLVERS_TRUSTED" ]] && RES_FLAGS+=(--resolvers-trusted "$RESOLVERS_TRUSTED")

confirm_long(){
  [[ "$ASSUME_YES" == "1" ]] && return 0
  local p="$1"
  read -r -p "${C_YEL}[?]${C_RESET} Run long phase '${C_BOLD}$p${C_RESET}'? [Y]es/[n]o(skip): " a </dev/tty 2>/dev/null || return 0
  case "$a" in n|N|no|NO) warn "Skipping '$p' by choice"; return 1;; *) return 0;; esac
}

build_input(){
  INPUT="$SUBS_DIR/active-input.txt"
  if [[ -n "$LIST" ]]; then cp "$LIST" "$INPUT"
  elif [[ -f "$SUBS_DIR/all-passive.txt" ]]; then cp "$SUBS_DIR/all-passive.txt" "$INPUT"; info "Using passive results: $(count "$INPUT") subdomains"
  else echo "$TARGET" > "$INPUT"; warn "No passive results — starting from root domain only."; fi
}

# =============================================================================
# PHASES
# =============================================================================
a_resolve(){
  build_input
  if need dnsx "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"; then
    info "Resolving live subdomains (dnsx)"
    dnsx -l "$INPUT" -silent -a -resp -o "$SUBS_DIR/resolved.txt" 2>/dev/null || true
    dnsx -l "$INPUT" -silent -o "$SUBS_DIR/live.txt" 2>/dev/null || true
    good "Live hosts: $(count "$SUBS_DIR/live.txt") -> subdomains/live.txt"
  else cp "$INPUT" "$SUBS_DIR/live.txt"; fi
  return 0
}

a_dnsbrute(){
  confirm_long dnsbrute || return 0
  # S2: DNS recursion check on the target's own nameservers (informational)
  if have dig; then
    info "DNS recursion check on $TARGET nameservers"
    : > "$SCOPE_DIR/dns-recursion.txt"
    for ns in $(dig +short NS "$TARGET" 2>/dev/null); do
      local nsip; nsip=$(dig +short "$ns" 2>/dev/null | head -1); [[ -z "$nsip" ]] && continue
      if dig +norecurse "@$nsip" "$TARGET" +time=3 +tries=1 2>/dev/null | grep -qi "flags:.* ra"; then
        echo "$ns ($nsip): recursion AVAILABLE" >> "$SCOPE_DIR/dns-recursion.txt"
      else echo "$ns ($nsip): recursion disabled" >> "$SCOPE_DIR/dns-recursion.txt"; fi
    done
    [[ -s "$SCOPE_DIR/dns-recursion.txt" ]] && good "-> scope/dns-recursion.txt"
  fi
  # brute
  local wl="$WORDLIST_DIR/dns-names.txt"
  [[ -f "$wl" ]] || wl="/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"
  [[ -f "$wl" ]] || { warn "No DNS wordlist (install SecLists). Skipping brute."; return 0; }
  [[ -s "$RESOLVERS" ]] || { warn "No resolvers ($RESOLVERS) — run ./update-resolvers.sh. Skipping brute."; return 0; }
  if need puredns "go install github.com/d3mondev/puredns/v2@latest"; then
    info "puredns bruteforce ($(basename "$wl"), $(count "$wl") names, $(count "$RESOLVERS") resolvers)"
    puredns bruteforce "$wl" "$TARGET" "${RES_FLAGS[@]}" --quiet -w "$SUBS_DIR/brute-resolved.txt" 2>/dev/null || true
    good "Brute-forced live: $(count "$SUBS_DIR/brute-resolved.txt")"
  elif need shuffledns "go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"; then
    shuffledns -d "$TARGET" -w "$wl" -r "$RESOLVERS" -mode bruteforce -silent -o "$SUBS_DIR/brute-resolved.txt" 2>/dev/null || true
  fi
  merge_unique "$SUBS_DIR/live.txt" "$SUBS_DIR/live.txt" "$SUBS_DIR/brute-resolved.txt"
  good "Live set now: $(count "$SUBS_DIR/live.txt")"
  return 0
}

a_permute(){
  confirm_long permute || return 0
  [[ -s "$SUBS_DIR/live.txt" ]] || { warn "No live hosts to permute."; return 0; }
  local perms="$SUBS_DIR/permutations.txt"; : > "$perms"
  if need gotator "go install github.com/Josue87/gotator@latest"; then
    gotator -sub "$SUBS_DIR/live.txt" -perm "$WORDLIST_DIR/permutations.txt" -depth 1 -numbers 5 -mindup -silent 2>/dev/null >> "$perms" || true
  elif need dnsgen "pip install dnsgen"; then
    dnsgen "$SUBS_DIR/live.txt" 2>/dev/null >> "$perms" || true
  fi
  # S1: altdns permutations (in addition to gotator/dnsgen)
  if have altdns; then
    info "altdns permutations"
    altdns -i "$SUBS_DIR/live.txt" -w "$WORDLIST_DIR/permutations.txt" -o "$SUBS_DIR/altdns-gen.txt" 2>/dev/null || true
    [[ -s "$SUBS_DIR/altdns-gen.txt" ]] && cat "$SUBS_DIR/altdns-gen.txt" >> "$perms"
  fi
  sort -u "$perms" -o "$perms"
  if [[ -s "$perms" ]] && have puredns && [[ -s "$RESOLVERS" ]]; then
    info "Resolving $(count "$perms") permutations"
    puredns resolve "$perms" "${RES_FLAGS[@]}" --quiet -w "$SUBS_DIR/permute-resolved.txt" 2>/dev/null || true
    merge_unique "$SUBS_DIR/live.txt" "$SUBS_DIR/live.txt" "$SUBS_DIR/permute-resolved.txt"
    good "Permutations resolved: $(count "$SUBS_DIR/permute-resolved.txt")  Live now: $(count "$SUBS_DIR/live.txt")"
  fi
  return 0
}

a_moreenum(){
  confirm_long moreenum || return 0
  local sub_tool="$HOME/tools/subscraper/subscraper.py"
  local sdz_dir="$HOME/tools/Subdomainizer"
  : > "$SUBS_DIR/moreenum.tmp"
  if [[ -f "$sub_tool" ]]; then
    info "subscraper recursive enum"
    ( cd "$HOME/tools/subscraper" && timeout -k 10 600 python3 subscraper.py -d "$TARGET" -o "$SUBS_DIR/subscraper.txt" ) 2>/dev/null || true
    [[ -s "$SUBS_DIR/subscraper.txt" ]] && cat "$SUBS_DIR/subscraper.txt" >> "$SUBS_DIR/moreenum.tmp"
  else warn "subscraper not found (~/tools/subscraper) — skipping"; fi
  if [[ -f "$sdz_dir/SubDomainizer.py" && -s "$WEB_DIR/live-web.txt" ]]; then
    info "SubDomainizer JS crawl (sample of 15 live hosts)"
    head -15 "$WEB_DIR/live-web.txt" | while read -r u; do
      ( cd "$sdz_dir" && timeout -k 5 120 python3 SubDomainizer.py -u "$u" -o "$SUBS_DIR/_sdz.txt" ) 2>/dev/null || true
      [[ -s "$SUBS_DIR/_sdz.txt" ]] && cat "$SUBS_DIR/_sdz.txt" >> "$SUBS_DIR/moreenum.tmp"
    done
  elif [[ ! -s "$WEB_DIR/live-web.txt" ]]; then warn "SubDomainizer needs live web hosts (run probe first)"; fi
  grep -iE "(^|\.)${TARGET//./\\.}$" "$SUBS_DIR/moreenum.tmp" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u > "$SUBS_DIR/moreenum.txt"
  rm -f "$SUBS_DIR/moreenum.tmp" "$SUBS_DIR/_sdz.txt"
  if [[ -s "$SUBS_DIR/moreenum.txt" ]] && have dnsx; then
    dnsx -l "$SUBS_DIR/moreenum.txt" -silent 2>/dev/null >> "$SUBS_DIR/live.txt" || true
    sort -u "$SUBS_DIR/live.txt" -o "$SUBS_DIR/live.txt"
    have "$HTTPX" && "$HTTPX" -l "$SUBS_DIR/moreenum.txt" -silent -random-agent 2>/dev/null >> "$WEB_DIR/live-web.txt"
    [[ -f "$WEB_DIR/live-web.txt" ]] && sort -u "$WEB_DIR/live-web.txt" -o "$WEB_DIR/live-web.txt"
  fi
  good "moreenum (subscraper + SubDomainizer): +$(count "$SUBS_DIR/moreenum.txt") candidate(s)"
  return 0
}

a_vhost(){
  confirm_long vhost || return 0
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts (run probe first)."; return 0; }
  need ffuf || return 0
  # custom keyword list from THIS target's discovered hostnames + SecLists vhost list
  local vwl="$SUBS_DIR/vhost-words.txt"
  keyword_wordlist "$SUBS_DIR/live.txt" "$vwl"
  local keywords; keywords=$(count "$vwl")
  local seclist="/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt"
  [[ -f "$seclist" ]] && cat "$seclist" >> "$vwl"
  sort -u "$vwl" -o "$vwl"
  info "vhost wordlist: $(count "$vwl") ($keywords target keywords + SecLists)"
  local total; total=$(count "$WEB_DIR/live-web.txt"); local i=0
  mkdir -p "$WEB_DIR/vhosts"
  while read -r u; do
    i=$((i+1)); local key; key=$(echo "$u" | sed 's#[^a-zA-Z0-9]#_#g')
    item_done vhost "$key" && { log "[$i/$total] vhost done: $u"; continue; }
    info "[$i/$total] vhost fuzz $u"
    ffuf -u "$u" -H "Host: FUZZ.$TARGET" -w "$vwl" -ac -s -t 30 -rate 150 \
         -o "$WEB_DIR/vhosts/${key}.json" -of json 2>/dev/null || true
    mark_item vhost "$key"
  done < "$WEB_DIR/live-web.txt"
  good "vhost discovery done -> web/vhosts/"
  return 0
}

a_probe(){
  [[ -s "$SUBS_DIR/live.txt" ]] || cp "$SUBS_DIR/active-input.txt" "$SUBS_DIR/live.txt" 2>/dev/null
  if need "$HTTPX" "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"; then
    info "httpx fingerprinting (status/title/tech/cdn/ip) — your XMind flags"
    "$HTTPX" -l "$SUBS_DIR/live.txt" -sc -title -td -server -ip -cname -cdn -location -fr -random-agent \
      -silent -o "$WEB_DIR/httpx.txt" 2>/dev/null || true
    "$HTTPX" -l "$SUBS_DIR/live.txt" -silent -random-agent 2>/dev/null | sort -u > "$WEB_DIR/live-web.txt" || true
    good "Live web hosts: $(count "$WEB_DIR/live-web.txt") -> web/live-web.txt (details: web/httpx.txt)"
  fi
  return 0
}

a_favicon(){
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts."; return 0; }
  if have "$HTTPX"; then
    info "Favicon hashing via httpx"
    "$HTTPX" -l "$WEB_DIR/live-web.txt" -favicon -silent 2>/dev/null > "$WEB_DIR/favicons.txt" || true
    good "Favicon hashes -> web/favicons.txt"
  fi
  # P2: FavFreak grouping + Shodan dork suggestions
  if [[ -f "$HOME/tools/FavFreak/favfreak.py" ]]; then
    info "FavFreak favicon grouping"
    ( cd "$HOME/tools/FavFreak" && cat "$WEB_DIR/live-web.txt" | python3 favfreak.py -o "$WEB_DIR/favfreak" >/dev/null 2>&1 ) || true
    good "FavFreak -> web/favfreak/ (pivot in Shodan: http.favicon.hash:<hash>)"
  else warn "FavFreak not found (~/tools/FavFreak) — httpx hashes still written"; fi
  return 0
}

a_portscan(){
  confirm_long portscan || return 0
  [[ -s "$SUBS_DIR/live.txt" ]] || { warn "No hosts to scan."; return 0; }
  local nflag="-top-ports 1000"
  [[ "$PORTS" == "full" ]] && nflag="-p -"
  [[ "$PORTS" =~ ^[0-9,]+$ ]] && nflag="-p $PORTS"
  if need naabu "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest (needs libpcap-dev)"; then
    info "naabu ($nflag, rate $RATE, connect scan)"
    naabu -l "$SUBS_DIR/live.txt" $nflag -rate "$RATE" -s c -silent -o "$PORTS_DIR/naabu.txt" 2>/dev/null || true
    good "Open ports: $(count "$PORTS_DIR/naabu.txt") -> ports/naabu.txt"
    if [[ -s "$PORTS_DIR/naabu.txt" ]] && have nmap; then
      info "nmap -sV on discovered host:port set"
      awk -F: '{print $1}' "$PORTS_DIR/naabu.txt" | sort -u > "$PORTS_DIR/_hosts.txt"
      local ports; ports=$(awk -F: '{print $2}' "$PORTS_DIR/naabu.txt" | sort -un | paste -sd,)
      nmap -sV -Pn -T4 -iL "$PORTS_DIR/_hosts.txt" -p "$ports" -oA "$PORTS_DIR/nmap" >/dev/null 2>&1 || true
      good "nmap -> ports/nmap.{nmap,gnmap,xml}"
    fi
  fi
  return 0
}

a_crawl(){
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts to crawl."; return 0; }
  : > "$URLS_DIR/crawl.tmp"
  if need katana "go install github.com/projectdiscovery/katana/cmd/katana@latest"; then
    info "katana crawl (+JS)"; katana -list "$WEB_DIR/live-web.txt" -jc -kf all -d 3 -silent 2>/dev/null >> "$URLS_DIR/crawl.tmp" || true
  fi
  if need gospider "go install github.com/jaeles-project/gospider@latest"; then
    info "gospider crawl"; gospider -S "$WEB_DIR/live-web.txt" -d 2 -t 10 -q 2>/dev/null | grep -oE 'https?://[^ ]+' >> "$URLS_DIR/crawl.tmp" || true
  fi
  if need hakrawler "go install github.com/hakluke/hakrawler@latest"; then
    info "hakrawler crawl"; hakrawler -d 2 -subs < "$WEB_DIR/live-web.txt" 2>/dev/null >> "$URLS_DIR/crawl.tmp" || true
  fi
  sort -u "$URLS_DIR/crawl.tmp" > "$URLS_DIR/katana.txt" 2>/dev/null; rm -f "$URLS_DIR/crawl.tmp"
  merge_unique "$URLS_DIR/all-urls.txt" "$URLS_DIR/katana.txt" "$URLS_DIR/archive.txt"
  grep -iE '\.js(\?|$)' "$URLS_DIR/all-urls.txt" 2>/dev/null | sort -u > "$URLS_DIR/js-all.txt"
  if [[ -s "$URLS_DIR/js-all.txt" ]] && have linkfinder; then
    info "LinkFinder over JS (first 50)"; : > "$URLS_DIR/js-endpoints.txt"
    head -50 "$URLS_DIR/js-all.txt" | while read -r j; do linkfinder -i "$j" -o cli 2>/dev/null >> "$URLS_DIR/js-endpoints.txt" || true; done
  fi
  good "All URLs: $(count "$URLS_DIR/all-urls.txt")  JS: $(count "$URLS_DIR/js-all.txt")"
  return 0
}

# D1: choose wordlists by detected tech (only existing files survive the filter)
pick_wordlists(){
  local tech="$1"; local SL="/usr/share/seclists/Discovery/Web-Content"; local out=""
  [[ "$tech" == *iis* || "$tech" == *asp* || "$tech" == *".net"* || "$tech" == *windows* ]] && out="$out $SL/IIS.fuzz.txt $SL/raft-medium-files.txt"
  [[ "$tech" == *php* ]] && out="$out $SL/raft-medium-files.txt $SL/PHP.fuzz.txt"
  [[ "$tech" == *java* || "$tech" == *tomcat* || "$tech" == *spring* || "$tech" == *jboss* ]] && out="$out $SL/raft-medium-directories.txt $SL/tomcat.txt $SL/Programming-Language-Specific/Java.txt"
  [[ "$tech" == *api* || "$tech" == *swagger* || "$tech" == *json* || "$tech" == *rest* ]] && out="$out $SL/api/api-endpoints.txt $SL/swagger.txt"
  if [[ -f "$WORDLIST_DIR/content.txt" ]]; then out="$out $WORDLIST_DIR/content.txt"
  elif [[ -f "$SL/raft-medium-directories.txt" ]]; then out="$out $SL/raft-medium-directories.txt"; fi
  local real=""; for w in $out; do [[ -f "$w" ]] && real="$real $w"; done
  echo "$real"
}

a_content(){
  confirm_long content || return 0
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts."; return 0; }
  need ffuf || return 0
  local total; total=$(count "$WEB_DIR/live-web.txt"); local i=0
  while read -r u; do
    i=$((i+1)); local key; key=$(echo "$u" | sed 's#[^a-zA-Z0-9]#_#g')
    item_done content "$key" && { log "[$i/$total] content done: $u"; continue; }
    local host; host=$(echo "$u" | sed -E 's#^[a-z]+://##; s#/.*##')
    local tech; tech=$(grep -iF "$host" "$WEB_DIR/httpx.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -d '[]')
    local wls; if [[ -n "$WL" ]]; then wls="$WL"; else wls=$(pick_wordlists "$tech"); fi
    if [[ -z "${wls// /}" ]]; then warn "no wordlist for $u (install SecLists / --wordlist); skipping"; mark_item content "$key"; continue; fi
    local tmpwl="$CONTENT_DIR/.wl_${key}.txt"; cat $wls 2>/dev/null | sed '/^$/d' | sort -u > "$tmpwl"
    info "[$i/$total] ffuf $u  ($(count "$tmpwl") words, tech: ${tech:-unknown})"
    ffuf -u "${u%/}/FUZZ" -w "$tmpwl" -mc 200,204,301,302,307,401,403,405,500 \
         -t 40 -rate 200 -ac -s -o "$CONTENT_DIR/${key}.json" -of json 2>/dev/null || true
    rm -f "$tmpwl"; mark_item content "$key"
  done < "$WEB_DIR/live-web.txt"
  good "Tech-aware content discovery done -> content/"
  return 0
}

a_screens(){
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts."; return 0; }
  if need gowitness "go install github.com/sensepost/gowitness@latest"; then
    info "gowitness screenshots"
    ( cd "$SHOTS_DIR" && gowitness scan file -f "$WEB_DIR/live-web.txt" --screenshot-path "$SHOTS_DIR" >/dev/null 2>&1 \
      || gowitness file -f "$WEB_DIR/live-web.txt" -P "$SHOTS_DIR" >/dev/null 2>&1 ) || true
    good "Screenshots -> screenshots/"
  fi
  return 0
}

a_takeover(){
  [[ -s "$SUBS_DIR/live.txt" ]] || return 0
  if need subzy "go install github.com/PentestPad/subzy@latest"; then
    info "subzy subdomain-takeover check"
    subzy run --targets "$SUBS_DIR/live.txt" --hide_fails 2>/dev/null > "$VULN_DIR/takeover.txt" || true
    good "Takeover -> vulns/takeover.txt"
  fi
  have nuclei && nuclei -l "$SUBS_DIR/live.txt" -t http/takeovers/ -silent -o "$VULN_DIR/takeover-nuclei.txt" 2>/dev/null || true
  return 0
}

a_nuclei(){
  confirm_long nuclei || return 0
  [[ -s "$WEB_DIR/live-web.txt" ]] || { warn "No live web hosts."; return 0; }
  if need nuclei "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"; then
    info "nuclei (native -resume so Ctrl-C is safe; DoS templates excluded)"
    nuclei -l "$WEB_DIR/live-web.txt" -severity low,medium,high,critical -etags dos,fuzz \
      -rl 150 -silent -o "$VULN_DIR/nuclei.txt" -resume "$STATE_DIR/nuclei-resume.cfg" 2>/dev/null || true
    good "nuclei findings: $(count "$VULN_DIR/nuclei.txt") -> vulns/nuclei.txt"
  fi
  return 0
}

a_report(){ print_summary; return 0; }

print_summary(){
  local f="$WORKSPACE/SUMMARY-active.md"
  {
    echo "# Active recon summary — $TARGET"
    echo "_$(date)_"; echo
    echo "| metric | count |"; echo "|---|---|"
    echo "| live hosts (resolved) | $(count "$SUBS_DIR/live.txt") |"
    echo "| brute-forced subs | $(count "$SUBS_DIR/brute-resolved.txt") |"
    echo "| permutation subs | $(count "$SUBS_DIR/permute-resolved.txt") |"
    echo "| moreenum subs | $(count "$SUBS_DIR/moreenum.txt") |"
    echo "| live web hosts | $(count "$WEB_DIR/live-web.txt") |"
    echo "| open ports | $(count "$PORTS_DIR/naabu.txt") |"
    echo "| crawled+archived URLs | $(count "$URLS_DIR/all-urls.txt") |"
    echo "| JS files | $(count "$URLS_DIR/js-all.txt") |"
    echo "| takeover hits | $(count "$VULN_DIR/takeover.txt") |"
    echo "| nuclei findings | $(count "$VULN_DIR/nuclei.txt") |"
    echo; echo "Workspace: \`$WORKSPACE\`"
  } | tee "$f"
}

# =============================================================================
run_one(){
  init_workspace "$1"
  banner "ACTIVE · $1"
  warn "Authorized targets only. Ctrl-C pauses; re-run to resume."
  run_phase resolve  "Resolve live subdomains"            a_resolve
  run_phase dnsbrute "DNS brute + recursion check (LONG)" a_dnsbrute
  run_phase permute  "Permutations: gotator/dnsgen/altdns (LONG)" a_permute
  run_phase probe    "httpx probe / fingerprint"          a_probe
  run_phase moreenum "subscraper + SubDomainizer (LONG)"  a_moreenum
  run_phase vhost    "Virtual-host discovery (LONG)"      a_vhost
  run_phase favicon  "Favicon hashing + FavFreak"         a_favicon
  run_phase portscan "Port scan naabu->nmap (LONG)"       a_portscan
  run_phase crawl    "Crawl katana/gospider/hakrawler"    a_crawl
  run_phase content  "Tech-aware content discovery (LONG)" a_content
  run_phase screens  "Screenshots (gowitness)"            a_screens
  run_phase takeover "Subdomain takeover checks"          a_takeover
  run_phase nuclei   "nuclei vuln scan (LONG)"            a_nuclei
  run_phase report   "Report / summary"                  a_report
  good "Active recon finished for $1"
}

if [[ -n "$LIST" && -z "$DOMAIN" ]]; then
  TGT="$(basename "$LIST" | sed 's/\.[^.]*$//')"; DOMAIN="$TGT"; run_one "$TGT"
else
  run_one "$DOMAIN"
fi
