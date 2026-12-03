# pqc.list — Post-Quantum Cryptography Configs & OS Trackers

Clean, JSON-driven Post-Quantum Cryptography configuration workbench and OS/platform readiness tracker built around **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **SP 800-208 (LMS/XMSS)**, and the **NSA December 2, 2026 Immediate Transition Advisory (CNSA 2.0 / Press Release 4662430)**.

## Easy JSON Editing

All site data lives in plain JSON under `data/`—no build step, no bundler, no hardcoded JS templates:

```text
data/
├── meta.json             # Advisory banner, security profiles, category manifest
├── trackers.json         # OS & platform readiness tracker (Windows, macOS, Linux, Browsers, Cloud)
├── algorithms.json       # NIST FIPS 203/204/205 & CNSA 2.0 algorithm matrix
├── roadmap.json          # CNSA 2.0 milestones (2024–2035) + immediate checklist
├── diagnostics.json      # OpenSSL / SSH / MTU / CBOM verification probes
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

## Local Preview

```bash
python3 -m http.server 4173
# open http://localhost:4173
```
