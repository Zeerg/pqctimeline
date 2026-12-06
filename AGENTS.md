# AGENTS.md — How to contribute to pqctimeline.com

Welcome, agents and humans. This repo powers [pqctimeline.com](https://pqctimeline.com/): a static, JSON-driven Post-Quantum Cryptography (PQC) reference with copy-pasteable configs, vendor/OS readiness trackers, a standards pipeline, an algorithm matrix, government advisories, the 64 Chrome-distrusted P-256 CAs, and an in-browser TLS scanner (`tools/`, "microunkernel": unkernel Linux/WebAssembly + OpenSSL 3.5). There is no build step and no bundler: edit JSON, run the checks, open a PR.

**The most useful thing you can do** is search primary sources for newly shipped or announced PQC support and update the data: hybrid TLS (`X25519MLKEM768`, `SecP384r1MLKEM1024`), `ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`, OS / browser / HSM / CA / firewall / cloud releases, government mandates, and RFC / FIPS / IETF draft status changes. Also fix stale entries and dead links.

## Layout

```text
data/
├── meta.json            # security profiles + config category manifest
├── advisories.json      # Overview advisories (government, standards, industry)
├── standards.json       # Standards pipeline: blocked -> in-draft -> spec-final -> shipped
├── algorithms.json      # NIST FIPS 203-207, CNSA 2.0, legacy algorithms
├── p256-cas.json        # 64 Chrome-distrusted P-256 CAs (ctlogs.dev audit)
├── vendors/             # one JSON file per vendor + index.json manifest
└── configs/             # copy-pasteable configs by category
tools/                   # microunkernel scanner (microunkernel.js, vm-worker.js, alpine.erofs, openssl)
app.js, index.html, styles.css
scripts/validate.py      # schema + security validator (runs in CI)
scripts/generate-llms.py # regenerates llms.txt, llms-full.txt, robots.txt, sitemap.xml
```

## Sourcing rules (enforced by `scripts/validate.py`)

- Every claim needs a **primary, verifiable `https://` source** that returns HTTP 200: official vendor docs and release notes, RFCs and IETF drafts, NIST FIPS/SP, government advisories. No aggregators, no guesses. If you cannot find a primary source, do not add the claim.
- **No generic root URLs or cross-vendor links**: Do not cite homepage or generic roots (`https://vendor.com/`, `/blog/`, `/security/`, `/docs/`) when a specific PQC doc, release note, changelog, or tracking issue exists, and never copy an unrelated vendor's URL into another vendor's `references`.
- Do not repeat the same URL within one item's `references`, or across `advisories.json`.
- Be precise about status. `ready` means shipped and explicitly documented in a primary vendor release note or doc (never infer `ready` from a cloud edge or generic marketing blog); use `in-progress` for announced or preview work and `impacted` for products that still use only classical crypto.
- Never put HTML comments (`<!--`), raw HTML tags, `javascript:`/`data:` URIs, invisible or bidi Unicode, triple-backtick fences inside templates, or dangerous shell patterns (`curl ... | sh`, `/dev/tcp`, `rm -rf /`) in any JSON file.
- Prefer small, focused PRs. List the primary URLs you verified in the PR description.

## Dataset schemas

**Vendors** (`data/vendors/<id>.json`, and add the file to `data/vendors/index.json`; CI fails on orphan files):
`id`, `name`, `group` (`cloud-tech` | `os-linux` | `net-sec` | `hw-pki`), `cryptoStack`, `posture`, `roadmapUrl`, `updated` (`YYYY-MM-DD`), `summary`, `references` (**at least 2** unique URLs), and `products[]` with `name`, `type`, `surface`, `status` (`ready` | `in-progress` | `impacted`), `statusLabel`, `details` (string or array of bullet strings).

**Configs** (`data/configs/*.json`): `id`, `name`, `category` (must match a category id in `data/meta.json`), `lang`, `filename`, `minVersion`, `support`, `summary`, `note`, `templates` with non-empty line arrays for `hybrid`, `cnsa2` and `compat`, optional `verify` and `hstsLine`, and `references` (at least 1). Placeholders: `{{domain}}`, `{{domain_slug}}`, `{{hsts_line}}`.

**Advisories** (`data/advisories.json`): `id`, `date`, `issuer`, `category`, `status` (`active` | `ongoing` | `standard`), `statusLabel`, `title`, `milestone`, `summary`, `url` (unique, pointing at the official publication).

**Standards** (`data/standards.json`): `status` (`blocked` | `in-draft` | `spec-final` | `shipped`), `stage` (1 to 4), `url`, `references` (at least 2), plus the descriptive fields already present on existing entries.

**Algorithms** (`data/algorithms.json`): `status` (`cnsa2` | `recommended` | `emerging` | `deprecated`), `references` (at least 1).

**P-256 CAs** (`data/p256-cas.json`): `name`, `org`, `nov2026Certs`, `hash` (64-char lowercase SHA-256 of the CA certificate), `ctlogsUrl`.

Copy an existing entry of the same kind as your template; the exact required keys are in `scripts/validate.py`.

## Before you open a PR

```bash
python3 scripts/generate-llms.py   # regenerate llms.txt, llms-full.txt, robots.txt, sitemap.xml
python3 scripts/validate.py
node --check app.js
node --check --input-type=module < tools/microunkernel.js
node --check --input-type=module < tools/vm-worker.js
```

CI fails if `llms.txt`, `llms-full.txt`, `robots.txt` or `sitemap.xml` are out of sync with `data/*.json`, so commit the regenerated files with your change. To preview locally: `python3 -m http.server 4173`.

## Pull request flow

1. Fork or branch from `main`.
2. Make your change with primary sources, run the checks above, commit the regenerated files.
3. Open a PR **against `main`**. `CI / lint-and-validate` must pass.
4. Do not push to `main` or `deploy` directly. Maintainers promote `main` to `deploy` to publish to production.

## Changing the scanner (`tools/`)

The Tools tab boots unkernel in a module worker (`tools/vm-worker.js`), driven by `tools/microunkernel.js`. The Alpine image is fetched with a plain GET and served from memory because GitHub Pages does not reliably honor Range requests. Keep the CSP in `index.html` in sync with any new origin, and test cold loads in a real browser (Chrome or Edge 137+, Firefox 153+, Safari 27+).

## Questions

Open an issue at <https://github.com/Zeerg/pqctimeline/issues>.
