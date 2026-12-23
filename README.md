# recon-framework

A personal, phased reconnaissance toolkit for **authorized** bug-bounty / pentest
recon, built from my XMind methodology (jhaddix TBHM "Level 1 & 2"). Free /
open-source tools only. Two drivers — **passive** (OSINT) and **active** (touches
the target) — sharing one resumable engine.

> ⚠️ Only run the active scanner against assets you have explicit permission to test.

## Layout
```
recon-framework/
├── passive-recon.sh      # TBHM level 1 — OSINT, no target-side packets
├── active-recon.sh       # resolve/brute/probe/portscan/crawl/content/nuclei...
├── setup.sh              # installs non-root tools, wordlists, tool configs
├── lib/common.sh         # engine: logging, resume/skip/pause, checkpoints
├── config/keys.env       # your API keys (git-ignored; from keys.env.example)
└── wordlists/            # resolvers.txt, permutations.txt, content.txt
```
Output per target lands in `~/recon/<target>/` (subdomains/, web/, urls/, ports/,
content/, screenshots/, vulns/, logs/, SUMMARY-*.{txt,md}).

## Quick start
```bash
./setup.sh                                   # 1) install tooling (then run the printed sudo line)
cp config/keys.env.example config/keys.env   # 2) add free API keys (optional but recommended)
./setup.sh                                   #    re-run once to wire keys into subfinder/shodan

./passive-recon.sh -d example.com            # 3) passive first
./active-recon.sh  -d example.com            # 4) active (reuses passive results automatically)
```

## Pause / resume / skip (your requirement)
- **Pause:** `Ctrl-C` any time — finished phases (and finished hosts inside content
  discovery / nuclei) are checkpointed.
- **Resume:** re-run the *same command* — completed work is skipped automatically.
- **Skip long phases:** `--skip dnsbrute,content,nuclei`
- **Run only one:** `--only probe`
- **Stop after a phase** (e.g. to do manual GitHub dorking): `--pause-after passub`
- **Redo:** `--force` (one phase via `--only`) or `--fresh` (wipe target state).
- Long phases also prompt `Run long phase 'X'? [Y/n]` unless you pass `--yes`.

## Phases
**passive:** `scope` → `passub` → `archive` → `osintkeys` → `consolidate`
**active:** `resolve` → `dnsbrute` → `permute` → `probe` → `favicon` →
`portscan` → `crawl` → `content` → `screens` → `takeover` → `nuclei` → `report`

## Tool map (XMind → implementation)
| Your card | Tool used (free) |
|---|---|
| IP Space / ASN (bgp.he.net, whois, hackertarget) | `asnmap`, `whois`, `amass intel`, manual checklist |
| Acquisitions (Crunchbase, Aleph, BuiltWith) | `scope/MANUAL-OSINT.md` checklist |
| Subdomain scraping (Amass/Subfinder/BBOT) | `subfinder -all`, `amass -passive`, `assetfinder`, crt.sh |
| GitHub subdomains | `github-subdomains` (needs `GITHUB_TOKEN`) |
| Subdomain brute (massdns/shuffledns/altdns) | `puredns`+`massdns` / `shuffledns`, `gotator`/`dnsgen` perms |
| httpx (your exact flags) | `httpx -sc -title -td -server -ip -cname -cdn -fr` |
| Favicon → Shodan | `httpx -favicon`, FavFreak (`~/tools/FavFreak`) |
| Port analysis (masscan→nmap) | `naabu`→`nmap -sV` (masscan optional, needs root) |
| Linked discovery / crawl (GoSpider/hakrawler/Subdomainizer) | `katana -jc`, `gau`, `waybackurls`, `linkfinder` |
| Screenshotting (Aquatone/EyeWitness) | `gowitness` |
| Subdomain takeover (Subzy/SubOver/nuclei) | `subzy`, `nuclei -t http/takeovers` |
| Content discovery (SecLists/OneListForAll/jhaddix) | `ffuf` + SecLists/OneListForAll |
| CVE/misconfig, templates | `nuclei` (low→critical) |
| Shodan / ReverseWhois (Whoxy) | `shodan` CLI, Whoxy API |

## API keys
All optional; each has a free tier. Fill `config/keys.env`, re-run `./setup.sh`.
Missing keys = that source is skipped, nothing breaks.
