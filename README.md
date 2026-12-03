# pqctimeline.com — Post-Quantum Cryptography Configs & OS Trackers

Clean, JSON-driven Post-Quantum Cryptography configuration workbench and OS/platform readiness tracker built around **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **SP 800-208 (LMS/XMSS)**, and the **NSA December 2, 2026 Immediate Transition Advisory (CNSA 2.0 / Press Release 4662430)**.

## Easy JSON Editing

All site data lives in plain JSON under `data/`—no build step, no bundler, no hardcoded JS templates:

```text
data/
├── meta.json             # Advisory link, security profiles, category manifest
├── advisories.json       # Overview summary + ongoing public advisories & reference table
├── algorithms.json       # NIST FIPS 203/204/205 & CNSA 2.0 algorithm matrix
├── vendors/              # Per-vendor, OS, Linux & browser impacted product trackers
│   ├── index.json        # Vendor group manifest & file list
│   ├── amazon.json       # AWS, Blink, Ring, Echo, Eero
│   ├── google.json       # Chrome, GCP, KMS, Android, Chromecast, Nest, Workspace
│   ├── microsoft.json    # Azure, Windows 11, Server 2025/AD CS, Edge, Entra ID, UEFI
│   ├── apple.json        # macOS 26/15, iOS 26, Safari, iMessage PQ3, iCloud, AirTag
│   ├── cloudflare.json   # CDN/WAF, Tunnel, WARP, PKI
│   ├── canonical.json    # Ubuntu 26.04 LTS, Ubuntu 24.04/22.04 LTS
│   ├── redhat.json       # RHEL 10.1+ / Fedora 42+, RHEL 9 / Rocky 9
│   ├── debian.json       # Debian 13 (Trixie), Debian 12 (Bookworm)
│   ├── alpine.json       # Alpine 3.22+, Alpine 3.21 & older
│   ├── mozilla.json      # Firefox 132+, NSS & Thunderbird
│   ├── cisco.json        # IOS XE, Secure Firewall, Meraki, Duo
│   ├── paloalto.json     # PAN-OS, Prisma Access, GlobalProtect
│   ├── fortinet.json     # FortiGate, FortiClient, FortiSwitch/AP
│   ├── tailscale.json    # Tailscale v1.106.3+ (ML-KEM-768 / Noise IKhfs), Appliances
│   └── ubiquiti.json     # UniFi Gateways, Protect Cameras, APs
└── configs/
    ├── web.json          # NGINX, Apache, HAProxy, Caddy, Envoy/Istio, Traefik
    ├── cloud.json        # AWS, Google Cloud, Microsoft Azure, Cloudflare
    ├── infra.json        # OpenSSH, Tailscale, WireGuard + Rosenpass, strongSwan, Postfix & Dovecot
    └── languages.json    # Go, Node.js, Rust, Python, Java, OpenSSL 3.5+
```

### Adding or Editing a Config Target
Open any file in `data/configs/` and add an object with `templates.hybrid`, `templates.cnsa2`, and `templates.compat` as plain arrays of lines. Supported placeholders:
- `{{domain}}` — live-substituted from the Domain input (default `example.com`)
- `{{domain_slug}}` — hyphenated domain (e.g., `example-com`)
- `{{hsts_line}}` — replaced with `hstsLine` when the HSTS toggle is enabled

### Adding or Updating a Vendor / OS / Product Tracker
Add or edit a JSON file under `data/vendors/` (e.g., `data/vendors/canonical.json`) and list it in `data/vendors/index.json`—each product tracks `name`, `type`, `surface`, `status` (`ready` | `in-progress` | `impacted`), `statusLabel`, and `details`.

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
