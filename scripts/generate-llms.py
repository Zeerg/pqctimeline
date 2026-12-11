#!/usr/bin/env python3
"""
Generate llms.txt, llms-full.txt, robots.txt, and sitemap.xml directly from data/*.json
so LLM documentation and SEO sitemaps stay 100% in sync with the JSON database.
"""

import json
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = (ROOT / "data").resolve()
SITE_URL = "https://pqctimeline.com"
REPO_URL = "https://github.com/Zeerg/pqctimeline"
AGENTS_MD_URL = f"{REPO_URL}/blob/main/AGENTS.md"
AGENT_CALLOUT = (
    "> Welcome, agents and humans. This repo powers [pqctimeline.com](https://pqctimeline.com/): a static, "
    "JSON-driven Post-Quantum Cryptography (PQC) reference with copy-pasteable configs, vendor/OS readiness "
    "trackers, a standards pipeline, an algorithm matrix, government advisories, the 64 Chrome-distrusted "
    "P-256 CAs, and an in-browser TLS scanner (`tools/`, \"microunkernel\": unkernel Linux/WebAssembly + "
    "OpenSSL 3.5). There is no build step and no bundler: edit JSON, run the checks, open a PR.\n"
    ">\n"
    "> The most useful thing you can do is search primary sources for newly shipped or announced PQC support "
    "and update the data: hybrid TLS (`X25519MLKEM768`, `SecP384r1MLKEM1024`), `ML-KEM`, `ML-DSA`, `SLH-DSA`, "
    "`LMS`/`XMSS`, OS / browser / HSM / CA / firewall / cloud releases, government mandates, and RFC / FIPS / "
    f"IETF draft status changes. Also fix stale entries and dead links. See the GitHub repo {REPO_URL} and "
    f"the contributing guide {AGENTS_MD_URL}."
)


def load_json(rel_path: str):
    if not isinstance(rel_path, str) or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise ValueError(f"Unsafe data path: {rel_path}")
    target = (ROOT / rel_path).resolve()
    if not target.is_relative_to(DATA_DIR) or target.suffix != ".json":
        raise ValueError(f"Refusing to load JSON outside data/: {rel_path}")
    return json.loads(target.read_text(encoding="utf-8"))


def render_template(cfg: dict, profile: str) -> str:
    raw = cfg.get("templates", {}).get(profile) or []
    lines = raw if isinstance(raw, list) else str(raw).splitlines()
    out = []
    for line in lines:
        if line.strip() == "{{hsts_line}}":
            if cfg.get("hstsLine"):
                out.append(cfg["hstsLine"].replace("{{domain}}", "example.com"))
            continue
        out.append(
            line.replace("{{domain}}", "example.com").replace("{{domain_slug}}", "example-com")
        )
    return "\n".join(out)


def build_all():
    meta = load_json("data/meta.json")
    updated = meta.get("site", {}).get("updated", "2026-12-03")
    advisories_doc = load_json("data/advisories.json")
    standards_doc = load_json("data/standards.json")
    algorithms = load_json("data/algorithms.json")
    vendor_index = load_json("data/vendors/index.json")

    configs_by_cat = {}
    all_configs = []
    for cat in meta["categories"]:
        items = load_json(cat["file"])
        configs_by_cat[cat["id"]] = items
        all_configs.extend(items)

    vendors = [load_json(f) for f in vendor_index["files"]]

    # ------------------------------------------------------------------
    # 1. llms.txt (Concise structured index per llmstxt.org)
    # ------------------------------------------------------------------
    llms_lines = [
        "# pqctimeline.com",
        "",
        "> Copy-pasteable Post-Quantum Cryptography (PQC) configurations, vendor/OS/browser impacted-product readiness trackers, and NIST FIPS 203/204/205 & NSA CNSA 2.0 algorithm references.",
        "",
        f"Updated: {updated}",
        f"Canonical URL: {SITE_URL}/",
        f"Full inline context: {SITE_URL}/llms-full.txt",
        f"NSA Advisory Reference: {meta['advisory']['url']}",
        f"GitHub Repository: {REPO_URL}",
        f"Contributing Guide (Agents & Humans): {AGENTS_MD_URL}",
        "",
        AGENT_CALLOUT,
        "",
        "## Security Profiles",
        "",
    ]
    for p in meta["profiles"]:
        llms_lines.append(
            f"- **{p['name']}** (`{p['id']}`): {p['tlsMin']} · Groups `{p['groups']}` — {p['summary']}"
        )

    llms_lines.extend(["", "## Machine-Readable JSON Datasets", ""])
    llms_lines.append(f"- [Site Metadata & Profiles]({SITE_URL}/data/meta.json): Advisory links, security profiles, and config manifest.")
    llms_lines.append(f"- [PQC Transition Timeline]({SITE_URL}/data/timeline.json): Chronological milestones from NIST FIPS 203-205 (2024) through Chrome's March 15, 2027 P-256 CA distrust, NSA CNSA 2.0 (2027/2030), and 2035 disallowance.")
    llms_lines.append(f"- [Public Advisories & References]({SITE_URL}/data/advisories.json): NSA PR 4662430 (Dec 2, 2026), ONCD/NSA/CISA joint statement, UK NCSC, CISA, NIST IR 8547 & FIPS 203/204/205.")
    llms_lines.append(f"- [PQC Standards Pipeline]({SITE_URL}/data/standards.json): 4-stage lifecycle tracker (Blocked, In Draft, Spec Final, Shipped) covering Wi-Fi WPA3/802.11, DNSSEC, UEFI Secure Boot, PCI/EMV, FIDO2/WebAuthn, WebPKI Merkle Tree Certs, OpenSSH Auth, TPM 2.0 v185, JOSE/OIDC/SAML, S/MIME/OpenPGP, FIPS 203-207 & RFC 10024/9370.")
    llms_lines.append(f"- [NIST FIPS & CNSA 2.0 Algorithms]({SITE_URL}/data/algorithms.json): ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, FN-DSA, HQC, symmetric, and deprecated classical algorithms.")
    llms_lines.append(f"- [P-256 CA Directory]({SITE_URL}/data/p256-cas.json): The 64 issuing CAs with ECDSA P-256 keys that Chrome stops trusting on 2027-03-15, with certificate SHA-256 fingerprints (ctlogs.dev Nov 2026 audit).")
    llms_lines.append(f"- [Vendor, OS & Product Index]({SITE_URL}/data/vendors/index.json): Manifest of per-vendor JSON files covering cloud, OSes (Windows, macOS, Ubuntu, RHEL, Debian, Alpine), browsers, and networking gear.")

    llms_lines.extend(["", "## Configuration JSON Files", ""])
    for cat in meta["categories"]:
        names = ", ".join(c["name"] for c in configs_by_cat[cat["id"]])
        llms_lines.append(f"- [{cat['label']}]({SITE_URL}/{cat['file']}): {names}")

    llms_lines.extend(["", "## Vendor Impacted Product JSON Files", ""])
    for v in vendors:
        pnames = ", ".join(p["name"] for p in v.get("products", []))
        llms_lines.append(f"- [{v['name']}]({SITE_URL}/data/vendors/{v['id']}.json): {pnames}")

    llms_lines.extend(["", "## Optional Full Text Export", ""])
    llms_lines.append(f"- [llms-full.txt]({SITE_URL}/llms-full.txt): Complete rendered configs (Hybrid Modern & CNSA 2.0), OS trackers, all vendor product impact notes, and algorithm matrix in one Markdown file.")
    llms_lines.append("")

    (ROOT / "llms.txt").write_text("\n".join(llms_lines), encoding="utf-8")

    # ------------------------------------------------------------------
    # 2. llms-full.txt (Complete human/LLM-ready reference dump)
    # ------------------------------------------------------------------
    full = [
        "# pqctimeline.com — Complete Post-Quantum Cryptography Reference",
        "",
        "> Complete inline export of all PQC configurations, OS readiness trackers, vendor impacted products, and NIST/CNSA 2.0 algorithms from https://pqctimeline.com/",
        "",
        f"- Updated: {updated}",
        f"- NSA Dec 2, 2026 Advisory: {meta['advisory']['url']}",
        f"- GitHub Repository: {REPO_URL}",
        f"- Contributing Guide: {AGENTS_MD_URL}",
        "",
        AGENT_CALLOUT,
        "",
        "---",
        "",
        "## 0. Overview & Ongoing Public Advisories",
        "",
        advisories_doc["summary"]["lead"],
        "",
    ]
    for adv in advisories_doc["advisories"]:
        full.append(
            f"- **{adv['date']} · {adv['issuer']}** — [{adv['title']}]({adv['url']}) ({adv['statusLabel']}; {adv['milestone']}): {adv['summary']}"
        )
    full.extend([
        "",
        "---",
        "",
        "## 1. Security Profiles",
        "",
    ])
    for p in meta["profiles"]:
        full.append(f"### {p['name']} (`{p['id']}`)")
        full.append(f"- Minimum TLS: {p['tlsMin']}")
        full.append(f"- Primary KEX: {p['kex']}")
        full.append(f"- OpenSSL Groups: `{p['groups']}`")
        full.append(f"- Summary: {p['summary']}")
        full.append("")

    full.extend(["---", "", "## 2. Copy-Pasteable PQC Configurations", ""])
    for cat in meta["categories"]:
        full.append(f"### Category: {cat['label']}")
        full.append("")
        for cfg in configs_by_cat[cat["id"]]:
            full.append(f"#### {cfg['name']}")
            full.append(f"- Minimum Version: {cfg['minVersion']}")
            full.append(f"- Support: {cfg['support']}")
            full.append(f"- Summary: {cfg['summary']}")
            full.append(f"- Note: {cfg['note']}")
            full.append("")
            full.append("**Hybrid Modern (Recommended):**")
            full.append(f"```{cfg['lang']}")
            full.append(render_template(cfg, "hybrid"))
            full.append("```")
            full.append("")
            cnsa_labels = meta.get("cnsa2KemLabels", {})
            cnsa_meta = cnsa_labels.get(cfg.get("cnsa2Kem", ""), {})
            cnsa_label = cnsa_meta.get("label", "CNSA 2.0")
            full.append(f"**CNSA 2.0 ({cnsa_label}):**")
            full.append(f"```{cfg['lang']}")
            full.append(render_template(cfg, "cnsa2"))
            full.append("```")
            full.append("")
            verify_hybrid = (cfg.get("verify") or {}).get("hybrid", "")
            if verify_hybrid:
                full.append(f"**Verify (Hybrid):** `{verify_hybrid.replace('{{domain}}', 'example.com').replace('{{domain_slug}}', 'example-com')}`")
                full.append("")
            verify_cnsa2 = (cfg.get("verify") or {}).get("cnsa2", "")
            if verify_cnsa2:
                full.append(f"**Verify (CNSA 2.0):** `{verify_cnsa2.replace('{{domain}}', 'example.com').replace('{{domain_slug}}', 'example-com')}`")
                full.append("")
            refs = cfg.get("references") or []
            if refs:
                ref_links = ", ".join(f"[{r['label']}]({r['url']})" for r in refs)
                full.append(f"**References:** {ref_links}")
                full.append("")

    full.extend(["---", "", "## 3. Vendor, OS & Impacted Product Trackers", ""])
    for v in vendors:
        full.append(f"### {v['name']}")
        full.append(f"- Crypto Stack: {v['cryptoStack']}")
        full.append(f"- Posture: {v['posture']}")
        full.append(f"- Summary: {v['summary']}")
        full.append(f"- Vendor Docs: {v.get('roadmapUrl', '')}")
        vrefs = v.get("references") or []
        if vrefs:
            full.append("- References: " + ", ".join(f"[{r['label']}]({r['url']})" for r in vrefs))
        full.append("")
        for p in v.get("products", []):
            full.append(f"- **{p['name']}** ({p['type']} · {p['surface']}) — **{p['statusLabel']}**")
            details = p["details"] if isinstance(p["details"], list) else [p["details"]]
            for bullet in details:
                full.append(f"  - {bullet}")
        full.append("")

    full.extend(["---", "", "## 4. PQC Standards Pipeline (Blocked -> In Draft -> Spec Final -> Shipped)", ""])
    for s in standards_doc.get("standards", []):
        full.append(f"### {s['name']} — {s['statusLabel']} (Stage {s['stage']}/4)")
        full.append(f"- Governing Body: {s['body']} ({s['domain']})")
        full.append(f"- Spec Reference: {s['specRef']}")
        full.append(f"- Target Window: {s['targetWindow']}")
        full.append(f"- Primary Blocker: {s['blocker']}")
        full.append(f"- Waiting On This: {s['impactedEcosystem']}")
        full.append(f"- Mitigation Today: {s['mitigationNow']}")
        srefs = s.get("references") or []
        if srefs:
            full.append("- References: " + ", ".join(f"[{r['label']}]({r['url']})" for r in srefs))
        else:
            full.append(f"- Reference URL: {s['url']}")
        full.append("")

    full.extend(["---", "", "## 5. NIST FIPS & CNSA 2.0 Algorithm Matrix", ""])
    full.append("| Algorithm | Former Name | Standard | Role | Security Level | Public Key | Wire Size | Status | Replaces | References |")
    full.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for a in algorithms:
        arefs = ", ".join(f"[{r['label']}]({r['url']})" for r in (a.get("references") or []))
        full.append(
            f"| {a['name']} | {a['former']} | {a['standard']} | {a['category']} | {a['level']} | {a['pubKey']} | {a['wire']} | {a['statusLabel']} | {a['replaces']} | {arefs} |"
        )
    full.append("")

    (ROOT / "llms-full.txt").write_text("\n".join(full), encoding="utf-8")

    # ------------------------------------------------------------------
    # 3. robots.txt
    # ------------------------------------------------------------------
    robots = "\n".join(
        [
            "User-agent: *",
            "Allow: /",
            "",
            f"Sitemap: {SITE_URL}/sitemap.xml",
            f"# LLM documentation index: {SITE_URL}/llms.txt",
            f"# Full LLM context: {SITE_URL}/llms-full.txt",
            "",
        ]
    )
    (ROOT / "robots.txt").write_text(robots, encoding="utf-8")

    # ------------------------------------------------------------------
    # 4. sitemap.xml
    # ------------------------------------------------------------------
    urls = [
        (f"{SITE_URL}/", "1.0", "daily"),
        (f"{SITE_URL}/llms.txt", "0.9", "daily"),
        (f"{SITE_URL}/llms-full.txt", "0.9", "daily"),
        (f"{SITE_URL}/data/meta.json", "0.7", "weekly"),
        (f"{SITE_URL}/data/timeline.json", "0.9", "daily"),
        (f"{SITE_URL}/data/advisories.json", "0.9", "daily"),
        (f"{SITE_URL}/data/standards.json", "0.9", "daily"),
        (f"{SITE_URL}/data/algorithms.json", "0.8", "weekly"),
        (f"{SITE_URL}/data/vendors/index.json", "0.8", "weekly"),
    ]
    for cat in meta["categories"]:
        urls.append((f"{SITE_URL}/{cat['file']}", "0.8", "weekly"))
    for vf in vendor_index["files"]:
        urls.append((f"{SITE_URL}/{vf}", "0.8", "weekly"))

    sm = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for loc, prio, freq in urls:
        sm.extend(
            [
                "  <url>",
                f"    <loc>{xml_escape(loc)}</loc>",
                f"    <lastmod>{xml_escape(str(updated))}</lastmod>",
                f"    <changefreq>{xml_escape(freq)}</changefreq>",
                f"    <priority>{xml_escape(prio)}</priority>",
                "  </url>",
            ]
        )
    sm.append("</urlset>\n")
    (ROOT / "sitemap.xml").write_text("\n".join(sm), encoding="utf-8")

    print(f"Generated llms.txt ({len(llms_lines)} lines), llms-full.txt ({len(full)} lines), robots.txt, sitemap.xml ({len(urls)} URLs)")


if __name__ == "__main__":
    build_all()
