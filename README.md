# pqctimeline.com — Post-Quantum Cryptography Configs & OS Trackers

[![CI](https://github.com/Zeerg/pqctimeline/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zeerg/pqctimeline/actions/workflows/ci.yml)
[![Deploy GitHub Pages](https://github.com/Zeerg/pqctimeline/actions/workflows/deploy.yml/badge.svg?branch=deploy)](https://github.com/Zeerg/pqctimeline/actions/workflows/deploy.yml)
[![Live Site](https://img.shields.io/badge/live-pqctimeline.com-0969da)](https://pqctimeline.com/)
[![llms.txt](https://img.shields.io/badge/LLM-llms.txt-1a7f37)](https://pqctimeline.com/llms.txt)

Clean, JSON-driven Post-Quantum Cryptography configuration workbench and OS/platform readiness tracker built around **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **SP 800-208 (LMS/XMSS)**, and the **NSA December 2, 2026 Immediate Transition Advisory (CNSA 2.0 / Press Release 4662430)**.

## Easy JSON Editing

All site data lives in plain JSON under `data/`—no build step, no bundler, no hardcoded JS templates:

```text
data/
├── meta.json             # Advisory link, security profiles, category manifest
├── advisories.json       # Overview summary + government, standards & industry advisories
├── standards.json        # Dedicated Standards tab: 4-stage pipeline (Blocked, Draft, Spec Final, Shipped)
├── algorithms.json       # NIST FIPS 203/204/205/206/207, CNSA 2.0 & legacy algorithm matrix
├── p256-cas.json         # 64 Chrome-distrusted P-256 issuing CAs (ctlogs.dev audit) used by the Tools scanner
├── vendors/              # 140 vendor, cloud, OS, database, networking & hardware trackers
│   ├── index.json        # Vendor group manifest & file list
│   ├── amazon.json       # AWS (27 services), Blink, Ring, Echo, Eero
│   ├── google.json       # Chrome, GCP, KMS, Android, Chromecast, Nest, Workspace
│   ├── microsoft.json    # Azure, Windows 11, Server 2025/AD CS, Edge, Entra ID, UEFI
│   ├── apple.json        # macOS 26/15, iOS 26, Safari, iMessage PQ3, iCloud, AirTag
│   ├── cloudflare.json   # CDN/WAF, Tunnel, WARP, PKI
│   ├── kubernetes.json   # Kubernetes, EKS, Ingress, cert-manager, Istio/Envoy
│   ├── gitlab.json       # Self-hosted GitLab (gitlab.rb, gitlab-sshd, Ruby/Puma)
│   └── ...               # Linux/BSD distros, hosted DBs, HSM/PKI, IdPs, firewalls & SaaS
└── configs/              # 75 copy-pasteable configs
    ├── web.json          # NGINX, Apache, HAProxy, Caddy, Envoy/Istio, Traefik, GitLab
    ├── cloud.json        # AWS, Google Cloud, Microsoft Azure, Cloudflare
    ├── k8s.json          # Kubernetes Ingress, EKS, Gateway API, Istio, Control Plane
    ├── infra.json        # OpenSSH, Tailscale, WireGuard + Rosenpass, strongSwan, Postfix, FreeRADIUS, Kerberos
    ├── pki-disk.json     # Windows Schannel, BitLocker, LUKS2, AWS KMS, Vault, Postgres, Redis/Valkey, Cosign ML-DSA
    └── languages.json    # Go, Node.js, Rust, Python, Java, .NET 10, Ruby/Puma, OpenSSL 3.5+, cURL Audit

tools/                    # microunkernel: in-browser Linux (unkernel) + OpenSSL 3.5 TLS/PQC scanner
├── microunkernel.js      # scanner module (probes, parsers, RPC client)
├── vm-worker.js          # module worker that owns the VM
├── alpine.erofs          # unmodified unkernel Alpine 3.24 image
└── openssl-3.5.10-aarch64.gz
```

Current dataset: 46 advisories, 22 standards, 12 algorithms, 140 vendors, 75 configs, 64 P-256 CAs.

### Adding or Editing a Config Target
Open any file in `data/configs/` and add an object with `templates.hybrid`, `templates.cnsa2`, and `templates.compat` as plain arrays of lines. Supported placeholders:
- `{{domain}}` — live-substituted from the Domain input (default `example.com`)
- `{{domain_slug}}` — hyphenated domain (e.g., `example-com`)
- `{{hsts_line}}` — replaced with `hstsLine` when the HSTS toggle is enabled

### Adding or Updating a Vendor / OS / Product Tracker
Add or edit a JSON file under `data/vendors/` (e.g., `data/vendors/canonical.json`) and list it in `data/vendors/index.json`—each product tracks `name`, `type`, `surface`, `status` (`ready` | `in-progress` | `impacted`), `statusLabel`, and `details`.

## Mandatory Primary References Standard

Every dataset entry on `pqctimeline.com` **must** cite primary, verifiable `https://` documentation, RFCs, FIPS/SP standards, or vendor security advisories—enforced automatically in CI by `scripts/validate.py`:

```json
"references": [
  {
    "label": "Official Specification or Vendor PQC Docs",
    "url": "https://..."
  }
]
```

- **Configs (`data/configs/*.json`):** Required `references` array (`>= 1` primary source).
- **Vendors (`data/vendors/*.json`):** Required `roadmapUrl` and `references` array (`>= 2` primary sources).
- **Standards (`data/standards.json`):** Required `url` and `references` array (`>= 2` authoritative spec/WG sources).
- **Algorithms (`data/algorithms.json`):** Required `references` array (`>= 1` NIST/IETF/NSA source).
- **Advisories (`data/advisories.json`):** Required `url` pointing directly to the official publication.

## Contributing (Humans & AI Agents)

Contributions are welcome, and **AI agents are explicitly invited** to help search for and update data. Read [AGENTS.md](AGENTS.md) for the schemas, sourcing rules and PR flow. In short:

1. Fork or branch from `main`.
2. Update the JSON under `data/` with **primary `https://` references** (vendor docs, RFCs, NIST, government advisories).
3. Run `python3 scripts/generate-llms.py`, `python3 scripts/validate.py` and the JS checks below, and commit the regenerated `llms*.txt`, `robots.txt` and `sitemap.xml`.
4. Open a pull request against `main` and let `CI / lint-and-validate` pass.

## Validate & Regenerate `llms.txt`, `llms-full.txt` & `sitemap.xml`

After editing any JSON file under `data/`, regenerate the LLM index and SEO sitemap and run the schema + security validator:

```bash
python3 scripts/generate-llms.py
python3 scripts/validate.py
node --check app.js
node --check --input-type=module < tools/microunkernel.js
node --check --input-type=module < tools/vm-worker.js
```

## Release Flow

- Changes merge via pull request into `main` (validated by `CI / lint-and-validate`).
- Production publishes automatically to [pqctimeline.com](https://pqctimeline.com/) via `Deploy GitHub Pages` when `main` is promoted into the protected `deploy` branch.

## Local Preview

```bash
python3 -m http.server 4173
# open http://localhost:4173
```
