#!/usr/bin/env python3
"""
Generate llms.txt, llms-full.txt, robots.txt, and sitemap.xml directly from data/*.json
so LLM documentation and SEO sitemaps stay 100% in sync with the JSON database.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE_URL = "https://pqctimeline.com"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")


def load_json(rel_path: str):
    return json.loads((ROOT / rel_path).read_text(encoding="utf-8"))


def render_template(cfg: dict, profile: str) -> str:
    raw = cfg.get("templates", {}).get(profile) or cfg.get("templates", {}).get("hybrid") or []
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
    trackers = load_json("data/trackers.json")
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
        "> Copy-pasteable Post-Quantum Cryptography (PQC) configurations, OS/platform readiness trackers, vendor impacted-product inventories, and NIST FIPS 203/204/205 & NSA CNSA 2.0 algorithm references.",
        "",
        f"Updated: {TODAY}",
        f"Canonical URL: {SITE_URL}/",
        f"Full inline context: {SITE_URL}/llms-full.txt",
        f"NSA Advisory Reference: {meta['advisory']['url']}",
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
    llms_lines.append(f"- [OS & Browser PQC Trackers]({SITE_URL}/data/trackers.json): Windows 11/Server 2025, macOS 26/15, iOS/Android, Ubuntu, Debian, RHEL/Fedora, Alpine, Chrome, Firefox, Safari.")
    llms_lines.append(f"- [NIST FIPS & CNSA 2.0 Algorithms]({SITE_URL}/data/algorithms.json): ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, HQC, symmetric, and deprecated classical algorithms.")
    llms_lines.append(f"- [Vendor Index]({SITE_URL}/data/vendors/index.json): Manifest of per-vendor impacted product JSON files.")

    llms_lines.extend(["", "## Configuration JSON Files", ""])
    for cat in meta["categories"]:
        names = ", ".join(c["name"] for c in configs_by_cat[cat["id"]])
        llms_lines.append(f"- [{cat['label']}]({SITE_URL}/{cat['file']}): {names}")

    llms_lines.extend(["", "## Vendor Impacted Product JSON Files", ""])
    for v in vendors:
        pnames = ", ".join(p["name"] for p in v.get("products", []))
        llms_lines.append(f"- [{v['name']}]({SITE_URL}/data/vendors/{v['id']}.json): {pnames}")

    llms_lines.extend(["", "## Optional Full Text Export", ""])
    llms_lines.append(f"- [llms-full.txt]({SITE_URL}/llms-full.txt): Complete rendered configs (Hybrid Modern & CNSA 2.0 Strict), OS trackers, all vendor product impact notes, and algorithm matrix in one Markdown file.")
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
        f"- Updated: {TODAY}",
        f"- NSA Dec 2, 2026 Advisory: {meta['advisory']['url']}",
        "",
        "---",
        "",
        "## 1. Security Profiles",
        "",
    ]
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
            full.append("**CNSA 2.0 Strict:**")
            full.append(f"```{cfg['lang']}")
            full.append(render_template(cfg, "cnsa2"))
            full.append("```")
            full.append("")
            verify = cfg.get("verify", {}).get("hybrid", "")
            if verify:
                full.append(f"**Verify:** `{verify.replace('{{domain}}', 'example.com')}`")
                full.append("")

    full.extend(["---", "", "## 3. OS, Linux & Browser PQC Readiness Trackers", ""])
    for item in trackers["items"]:
        full.append(f"### {item['name']} — {item['statusLabel']}")
        full.append(f"- Crypto Stack: {item['stack']}")
        full.append(f"- TLS Key Exchange: {item['tlsKexLabel']}")
        full.append(f"- Signatures / PKI: {item['signaturesLabel']}")
        full.append(f"- Operator Action: {item['action']}")
        full.append(f"- Notes: {item['notes']}")
        full.append("")

    full.extend(["---", "", "## 4. Vendor & Impacted Product Trackers", ""])
    for v in vendors:
        full.append(f"### {v['name']}")
        full.append(f"- Crypto Stack: {v['cryptoStack']}")
        full.append(f"- Posture: {v['posture']}")
        full.append(f"- Summary: {v['summary']}")
        full.append(f"- Vendor Docs: {v.get('roadmapUrl', '')}")
        full.append("")
        for p in v.get("products", []):
            full.append(
                f"- **{p['name']}** ({p['type']} · {p['surface']}) — **{p['statusLabel']}**: {p['details']}"
            )
        full.append("")

    full.extend(["---", "", "## 5. NIST FIPS & CNSA 2.0 Algorithm Matrix", ""])
    full.append("| Algorithm | Former Name | Standard | Role | Security Level | Public Key | Wire Size | Status | Replaces |")
    full.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for a in algorithms:
        full.append(
            f"| {a['name']} | {a['former']} | {a['standard']} | {a['category']} | {a['level']} | {a['pubKey']} | {a['wire']} | {a['statusLabel']} | {a['replaces']} |"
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
        (f"{SITE_URL}/data/trackers.json", "0.8", "weekly"),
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
                f"    <loc>{loc}</loc>",
                f"    <lastmod>{TODAY}</lastmod>",
                f"    <changefreq>{freq}</changefreq>",
                f"    <priority>{prio}</priority>",
                "  </url>",
            ]
        )
    sm.append("</urlset>\n")
    (ROOT / "sitemap.xml").write_text("\n".join(sm), encoding="utf-8")

    print(f"Generated llms.txt ({len(llms_lines)} lines), llms-full.txt ({len(full)} lines), robots.txt, sitemap.xml ({len(urls)} URLs)")


if __name__ == "__main__":
    build_all()
