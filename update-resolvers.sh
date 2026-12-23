#!/usr/bin/env bash
# =============================================================================
# recon-framework :: update-resolvers.sh
# Build a fresh, *validated* list of good public DNS resolvers for the DNS
# brute-force phase, plus a small trusted list for puredns' validation pass.
#   - If dnsvalidator is installed, it scans public-dns.info and keeps only
#     resolvers that answer correctly and aren't poisoned (best quality).
#   - Otherwise it falls back to the trickest curated list.
# Run this occasionally; resolver health drifts over time.
# =============================================================================
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/lib/common.sh"
banner "UPDATE RESOLVERS"
mkdir -p "$WORDLIST_DIR"

if have dnsvalidator; then
  info "dnsvalidator — validating public resolvers (a few minutes)…"
  dnsvalidator -tL https://public-dns.info/nameservers.txt -threads 100 \
    -o "$WORDLIST_DIR/resolvers.txt" 2>/dev/null \
    || warn "dnsvalidator failed; keeping existing resolvers.txt"
else
  warn "dnsvalidator not installed ('pip install --user --break-system-packages dnsvalidator')."
  info "Falling back to trickest curated resolvers."
  curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
    -o "$WORDLIST_DIR/resolvers.txt" || err "download failed"
fi

# small, high-trust list for the validation/wildcard pass
curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \
  -o "$WORDLIST_DIR/resolvers-trusted.txt" 2>/dev/null
[[ -s "$WORDLIST_DIR/resolvers-trusted.txt" ]] || \
  printf '8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n208.67.222.222\n' > "$WORDLIST_DIR/resolvers-trusted.txt"

good "resolvers.txt: $(count "$WORDLIST_DIR/resolvers.txt")   resolvers-trusted.txt: $(count "$WORDLIST_DIR/resolvers-trusted.txt")"
