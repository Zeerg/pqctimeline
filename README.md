# PQC.LIST — Strong Post-Quantum Crypto for Everything

A zero-dependency, copy-pasteable Post-Quantum Cryptography (PQC) configuration reference inspired by `cipherli.st` and built around **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **NIST SP 800-208 (LMS/XMSS)**, and the **NSA December 2, 2026 Immediate Transition Advisory (CNSA 2.0 / Press Release 4662430)**.

## What's Included

- **3 Live Security Profiles**:
  - **Hybrid Modern (Recommended)** — `X25519MLKEM768` + classical fallback for immediate Harvest-Now-Decrypt-Later (HNDL) protection.
  - **CNSA 2.0 Strict (NSS / DoD Level 5)** — `SecP384r1MLKEM1024` / `ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `SHA-384+`, TLS 1.3 only.
  - **Transitional** — Hybrid PQ TLS 1.3 preferred with hardened AEAD-only TLS 1.2 fallback.
- **20 Production Configuration Targets**:
  - **Web Servers & Proxies:** NGINX, Apache (`mod_ssl`), HAProxy, Caddy, Envoy / Istio, Traefik
  - **Cloud Providers & Edge:** AWS (ALB/NLB/CloudFront Terraform), Google Cloud (Cloud Load Balancing), Microsoft Azure (Front Door), Cloudflare
  - **SSH, VPN & Mail:** OpenSSH 10.x, WireGuard + Rosenpass, strongSwan (RFC 9370 IKEv2), Postfix 3.10+ & Dovecot
  - **Languages & Runtimes:** Go 1.24+, Node.js v24.7+, Rust (`rustls`), Python (`ssl`), Java (JDK 24+ JEP 496/497), OpenSSL 3.5+ System Policy
- **Interactive Tooling**:
  - Live domain & HSTS substitution across all configs and verification commands
  - Custom Stack Playbook exporter (`pqc-migration-playbook-<domain>.md`)
  - Filterable NIST FIPS & CNSA 2.0 Algorithm Reference Matrix
  - Verification & 1.4 KB ClientHello Middlebox Fragmentation Diagnostics
  - CNSA 2.0 Timeline (2024–2035) + Persistent Migration Readiness Checklist

## Run Locally

Open `index.html` directly in any browser, or serve locally:

```bash
python3 -m http.server 8080
# then open http://localhost:8080
```

## Deploy

This is a 100% static site (no build step, no bundler, no runtime dependencies). Deploy the root directory directly to **Cloudflare Pages**, **GitHub Pages**, **Netlify**, or **AWS S3 + CloudFront**.
