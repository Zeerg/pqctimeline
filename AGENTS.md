# AGENTS.md — How to contribute to pqctimeline.com

Welcome, agents and humans. This repo powers [pqctimeline.com](https://pqctimeline.com/): a static, JSON-driven Post-Quantum Cryptography (PQC) reference with copy-pasteable configs, vendor/OS readiness trackers, a standards pipeline, an algorithm matrix, government advisories, the 64 Chrome-distrusted P-256 CAs, and an in-browser TLS scanner (`tools/`, "microunkernel": unkernel Linux/WebAssembly + OpenSSL 3.5). There is no build step and no bundler: edit JSON, run the checks, open a PR.

**The most useful thing you can do** is search primary sources for newly shipped or announced PQC support and update the data: hybrid TLS (`X25519MLKEM768`, `SecP384r1MLKEM1024`), `ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`, OS / browser / HSM / CA / firewall / cloud releases, government mandates, and RFC / FIPS / IETF draft status changes. Also fix stale entries and dead links.

## Layout

```text
data/
├── index.json           # generated dataset manifest (counts, updated dates, canonical URLs)
├── meta.json            # security profiles + config category manifest
├── timeline.json        # Overview PQC milestone timeline
├── advisories.json      # Overview advisories (government, standards, industry)
├── standards.json       # Standards pipeline: blocked -> in-draft -> spec-final -> shipped
├── algorithms.json      # NIST FIPS 203-207, CNSA 2.0, legacy algorithms
├── p256-cas.json        # 64 Chrome-distrusted P-256 CAs (ctlogs.dev audit)
├── vendors/             # one JSON file per vendor + index.json manifest
└── configs/             # copy-pasteable configs by category
tools/                   # microunkernel scanner (microunkernel.js, vm-worker.js, alpine.erofs, openssl)
js/config-render.js      # config template/verify renderer & CNSA 2.0 KEM label resolver
app.js, index.html, styles.css
scripts/validate.py      # schema + security validator (runs in CI)
scripts/config_checks.py # CNSA 2.0 template & verify.cnsa2 lint checks (imported by validate.py)
scripts/generate-llms.py # regenerates llms.txt, llms-full.txt, data/index.json, robots.txt, sitemap.xml
scripts/stage-site.sh    # stages public static site allowlist into _site/
scripts/check-site.py    # verifies local links in staged index.html, sitemap.xml, llms.txt
```

## Sourcing rules (enforced by `scripts/validate.py`)

- Every claim needs a **primary, verifiable `https://` source** that returns HTTP 200: official vendor docs and release notes, RFCs and IETF drafts, NIST FIPS/SP, government advisories. No aggregators, no guesses, and never commit search/grounding redirect URLs (`vertexaisearch.cloud.google.com/grounding-api-redirect`, `google.com/url?`, link shorteners). If you cannot find a primary source that returns HTTP 200, do not add the claim.
- **No generic root URLs or cross-vendor links**: Do not cite homepage or generic roots (`https://vendor.com/`, `/blog/`, `/security/`, `/docs/`, or IETF `/wg/*/about/`) when a specific PQC doc, release note, changelog, RFC/draft, or tracking issue exists, and never copy an unrelated vendor's URL into another vendor's `references`.
- Do not repeat the same URL within one item's `references`, or across `advisories.json`.
- Be precise about status. `ready` means shipped and explicitly documented in a primary vendor release note or doc (never infer `ready` from a cloud edge, CDN proxy, base OS OpenSSL, or generic marketing blog); use `in-progress` for announced or preview work and `impacted` for products that still use only classical crypto.
- Never put HTML comments (`<!--`), raw HTML tags, `javascript:`/`data:` URIs, invisible or bidi Unicode, triple-backtick fences inside templates, or dangerous shell patterns (`curl ... | sh`, `/dev/tcp`, `rm -rf /`) in any JSON file.
- Prefer small, focused PRs. List the primary URLs you verified in the PR description.

## Technical & anti-cheat guardrails

Common accuracy traps caught across audits (do not reintroduce these):

- **Java / JVM**: JDK 24 (`JEP 496`/`497`) added `ML-KEM`/`ML-DSA` JCA APIs only; TLS 1.3 hybrid `X25519MLKEM768` landed in **JDK 27 (`JEP 527`)**.
- **PostgreSQL 18**: `ssl_groups` defaults to `'X25519:prime256v1'` (classical); `X25519MLKEM768` must be explicitly configured.
- **OpenSSH**: `10.0` made `mlkem768x25519-sha256` default; `WarnWeakCrypto` landed in **`10.1`**.
- **Dovecot 2.4**: renamed SSL directives (`ssl_server_cert_file`, `ssl_server_key_file`, `ssl_server_prefer_ciphers`); `ssl_dh` was removed.
- **NGINX / GitLab Omnibus**: never put TLS 1.3 cipher suites (`TLS_AES_*`) inside `ssl_ciphers` (`SSL_CTX_set_cipher_list` rejects them and crashes startup).
- **Traefik**: `curvePreferences` with `X25519MLKEM768` requires **v3.5+** (PR #11731).
- **SOPS / age**: native `age1pq1...` hybrid recipients require **age v1.3.0+** and **SOPS v3.12.0+**.
- **Cloudflare Terraform v5**: use `cloudflare_zone_setting`, not the removed v4 `cloudflare_zone_settings_override`.
- **wolfSSL**: use `wolfSSL_CTX_set1_groups_list`, not non-existent `wolfSSL_CTX_UseKeyShare`.
- **NIST SP 800-208**: approves `LMS`/`XMSS` with `SHA-256` and `SHAKE256` only (excludes `SHA-512`).
- **AWS CloudFront**: strict TLS 1.3 PQ policy name is `TLSv1.3_2025` (with `v`), not `TLS1.3_2025`.
- **CockroachDB**: no `--min-tls-version` or `COCKROACH_MIN_TLS_VERSION` flag exists; enforce TLS 1.3 on client listeners via `--tls-cipher-suites`.
- **Scaleway Key Manager**: CLI subcommand is `scw keymanager` (no hyphen), while the REST API path is `/key-manager/v1alpha1/...`.
- **OpenSSL 3.5 docs & signing**: `docs.openssl.org/3.5/man1/` and `man3/` URLs use trailing slashes (`.html` returns 404); `ML-DSA`/`SLH-DSA` signing uses `openssl pkeyutl -sign -rawin`.
- **Oracle OCI API Gateway vs Flexible LB**: `oci_apigateway_gateway` manages TLS 1.3 and hybrid `ML-KEM` automatically in the OCI service plane (no `protocols`/`groups` HCL attributes); `oci_load_balancer_listener` with `TLSv1.3` requires a TLS 1.3-compatible `cipher_suite_name`.
- **Apache Tomcat**: `<SSLHostConfig groups="...">` takes a **comma-separated** list (e.g., `X25519MLKEM768,SecP384r1MLKEM1024,x25519`), not colon-separated.
- **Exim**: do not place TLS 1.3 cipher suites (`TLS_AES_*`) inside `tls_require_ciphers`; configure OpenSSL groups via `openssl_options` / `tls_eccurve` or system OpenSSL `crypto-policies`.
- **Fastly**: `.ssl_enable_pq_kex = true;` is a VCL backend attribute (not a REST API JSON field); client-to-Fastly edge PQ TLS is enabled automatically.
- **OpenLDAP**: `olcTLSProtocolMin: 3.4` enforces TLS 1.3 (wire version `0x0304`), whereas `3.3` is TLS 1.2.
- **AWS ELB PQ policies**: `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` is ALB-only (NLB uses `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` or `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`).
- **AWS KMS ML-DSA**: `aws kms sign` returns JSON with base64 `Signature` (no positional output file flag); `--message-type RAW` is limited to <= 4 KB (larger payloads require `--message-type EXTERNAL_MU` with 64-byte FIPS 204 `mu`).
- **Azure Front Door Terraform**: `azurerm_cdn_frontdoor_custom_domain` restricts `minimum_tls_version` to `"TLS12"`; pair with `azapi_update_resource` (`Microsoft.Cdn/profiles/customDomains@2026-07-01`) for `TLS13` and `serverTlsGroupPolicy`.
- **Google Cloud KMS PQC**: `gcloud kms keys create` uses `--purpose=asymmetric-signing` and lowercase hyphenated `--default-algorithm` (`pq-sign-ml-dsa-65`), whereas Terraform `google_kms_crypto_key` uses `ASYMMETRIC_SIGN` and uppercase enums (`PQ_SIGN_ML_DSA_65`).
- **Ruby 4.0 OpenSSL gem**: renamed `SSLContext#ecdh_curves=` to `SSLContext#groups=` (keeping `ecdh_curves=` as an alias) and added `SSLSocket#group`.
- **Config `verify` commands**: every `openssl s_client -connect` command must include `-servername` for SNI, and template placeholders are restricted to `{{domain}}`, `{{domain_slug}}`, and `{{hsts_line}}` (enforced by `scripts/validate.py`).
- **CNSA 2.0 (`cnsa2Kem` & `verify.cnsa2`)**: every config must declare an accurate `cnsa2Kem` (`configured` | `mixed` | `not-explicit` | `not-key-exchange`) matching its non-comment `templates.cnsa2` directives; `verify.cnsa2` must never test a `768` group and may test `1024` only when `cnsa2Kem` is `configured` or `mixed` (enforced by `scripts/config_checks.py`).

## Dataset schemas

**Vendors** (`data/vendors/<id>.json`, and add the file to `data/vendors/index.json`; CI fails on orphan files):
`id`, `name`, `group` (`cloud-tech` | `os-linux` | `net-sec` | `hw-pki`), `cryptoStack`, `posture`, `roadmapUrl`, `updated` (`YYYY-MM-DD`), `summary`, `references` (**at least 2** unique URLs), and `products[]` with `name`, `type`, `surface`, `status` (`ready` | `in-progress` | `impacted`), `statusLabel`, `details` (string or array of bullet strings).

**Configs** (`data/configs/*.json`): `id`, `name`, `category` (must match a category id in `data/meta.json`), `lang`, `filename`, `minVersion`, `support`, `cnsa2Kem` (`configured` | `mixed` | `not-explicit` | `not-key-exchange`), optional `cnsa2Gap` (`{ "reason", "url" }`), `summary`, `note`, `templates` with non-empty line arrays for `hybrid`, `cnsa2` and `compat`, optional `verify` and `hstsLine`, and `references` (at least 1). Placeholders: `{{domain}}`, `{{domain_slug}}`, `{{hsts_line}}`.

**Advisories** (`data/advisories.json`): `id`, `date`, `issuer`, `category`, `status` (`active` | `ongoing` | `standard`), `statusLabel`, `title`, `milestone`, `summary`, `url` (unique, pointing at the official publication).

**Standards** (`data/standards.json`): `status` (`blocked` | `in-draft` | `spec-final` | `shipped`), `stage` (1 to 4), `url`, `references` (at least 2), plus the descriptive fields already present on existing entries.

**Algorithms** (`data/algorithms.json`): `status` (`cnsa2` | `recommended` | `emerging` | `deprecated`), `references` (at least 1).

**P-256 CAs** (`data/p256-cas.json`): `name`, `org`, `nov2026Certs`, `hash` (64-char lowercase SHA-256 of the CA certificate), `ctlogsUrl`.

Copy an existing entry of the same kind as your template; the exact required keys are in `scripts/validate.py`.

## Before you open a PR

```bash
python3 scripts/generate-llms.py   # regenerate llms.txt, llms-full.txt, data/index.json, robots.txt, sitemap.xml
python3 scripts/validate.py
node --check app.js
node --check --input-type=module < tools/microunkernel.js
node --check --input-type=module < tools/vm-worker.js
bash scripts/stage-site.sh _site
python3 scripts/check-site.py _site
```

Any newly deployed root asset or JS module directory (such as `js/` or `lib/`) must be added to the canonical allowlist in `scripts/stage-site.sh`.

CI fails if `llms.txt`, `llms-full.txt`, `robots.txt`, `sitemap.xml`, or `data/index.json` are out of sync with `data/*.json`, so commit the regenerated files with your change. To preview locally: `python3 -m http.server 4173`.

## Pull request flow

1. Fork or branch from `main`.
2. Make your change with primary sources, run the checks above, commit the regenerated files.
3. Open a PR **against `main`**. `CI / lint-and-validate` must pass.
4. Do not push to `main` or `deploy` directly. Maintainers promote `main` to `deploy` to publish to production.

## Changing the scanner (`tools/`)

The Tools tab boots unkernel in a module worker (`tools/vm-worker.js`), driven by `tools/microunkernel.js`. The Alpine image is fetched with a plain GET and served from memory because GitHub Pages does not reliably honor Range requests. Keep the CSP in `index.html` in sync with any new origin, and test cold loads in a real browser (Chrome or Edge 137+, Firefox 153+, Safari 27+).

## Questions

Open an issue at <https://github.com/Zeerg/pqctimeline/issues>.
