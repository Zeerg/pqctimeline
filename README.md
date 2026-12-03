# pqctimeline.com — Post-Quantum Cryptography Configs & OS Trackers

Clean, JSON-driven Post-Quantum Cryptography configuration workbench and OS/platform readiness tracker built around **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **SP 800-208 (LMS/XMSS)**, and the **NSA December 2, 2026 Immediate Transition Advisory (CNSA 2.0 / Press Release 4662430)**.

## Easy JSON Editing

All site data lives in plain JSON under `data/`—no build step, no bundler, no hardcoded JS templates:

```text
data/
├── meta.json             # Advisory link, security profiles, category manifest
├── trackers.json         # OS, Linux & browser readiness trackers
├── algorithms.json       # NIST FIPS 203/204/205 & CNSA 2.0 algorithm matrix
├── vendors/              # Per-vendor impacted product trackers (one JSON per vendor)
│   ├── index.json        # Vendor group manifest & file list
│   ├── amazon.json       # AWS, Blink, Ring, Echo, Eero
│   ├── google.json       # Chrome, GCP, KMS, Android, Chromecast, Nest, Workspace
│   ├── microsoft.json    # Azure, Windows, Edge, Entra ID, UEFI
│   ├── apple.json        # macOS/iOS 26, iMessage PQ3, iCloud, AirTag
│   ├── cloudflare.json   # CDN/WAF, Tunnel, WARP, PKI
│   ├── cisco.json        # IOS XE, Secure Firewall, Meraki, Duo
│   ├── paloalto.json     # PAN-OS, Prisma Access, GlobalProtect
│   ├── fortinet.json     # FortiGate, FortiClient, FortiSwitch/AP
│   └── ubiquiti.json     # UniFi Gateways, Protect Cameras, APs
└── configs/
    ├── web.json          # NGINX, Apache, HAProxy, Caddy, Envoy/Istio, Traefik
    ├── cloud.json        # AWS, Google Cloud, Microsoft Azure, Cloudflare
    ├── infra.json        # OpenSSH, WireGuard + Rosenpass, strongSwan, Postfix & Dovecot
    └── languages.json    # Go, Node.js, Rust, Python, Java, OpenSSL 3.5+
```

### Adding or Editing a Config Target
Open any file in `data/configs/` and add an object with `templates.hybrid`, `templates.cnsa2`, and `templates.compat` as plain arrays of lines. Supported placeholders:
- `{{domain}}` — live-substituted from the Domain input (default `example.com`)
- `{{domain_slug}}` — hyphenated domain (e.g., `example-com`)
- `{{hsts_line}}` — replaced with `hstsLine` when the HSTS toggle is enabled

### Adding or Updating an OS / Platform Tracker
Edit `data/trackers.json` directly—each entry tracks `name`, `group` (`os` | `linux` | `browser` | `cloud`), `stack`, `tlsKex`, `signatures`, `status` (`default` | `ready` | `legacy`), `action`, and `notes`.

## Regenerate `llms.txt`, `llms-full.txt` & `sitemap.xml`

After editing any JSON file under `data/`, regenerate the LLM index and SEO sitemap in one command:

```bash
python3 scripts/generate-llms.py
```

## Local Preview

```bash
python3 -m http.server 4173
# open http://localhost:4173
```
