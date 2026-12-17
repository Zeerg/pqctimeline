#!/usr/bin/env python3
"""
Schema, JSON integrity, asset reference, CNAME, and security validator for pqctimeline.com.
Guards against:
  - Broken JSON / missing required schema fields / orphan files
  - Path traversal outside data/
  - Non-HTTPS / javascript: / Markdown-breaking URLs
  - Invalid IDs that could break HTML attributes
  - Indirect LLM prompt injection (stealth Unicode Tag/Bidi/zero-width chars,
    HTML comments, instruction-override markers, Markdown code-fence breakouts)
  - Malicious copy-pasteable shell payloads (pipe-to-shell RCE, destructive commands)
Exits non-zero on any lint, schema, or security error.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import config_checks
import timeline_checks

ROOT = Path(os.environ.get("PQCTIMELINE_ROOT") or Path(__file__).resolve().parent.parent).resolve()
DATA_DIR = (ROOT / "data").resolve()
ERRORS: list[str] = []

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SAFE_URL_RE = re.compile(r"^https://[^\s\"'<>()\[\]]+$")

# Banned redirect/shortener or overly generic root URLs that must never be committed
BANNED_URL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("grounding/search redirect URL", re.compile(r"^https://(vertexaisearch\.cloud\.google\.com/grounding-api-redirect|www\.google\.com/url\?|t\.co/|bit\.ly/)", re.I)),
    ("generic blog/docs root URL", re.compile(
        r"^https://("
        r"kubernetes\.io/blog|blog\.mozilla\.org/security|docs\.haproxy\.org|developer\.konghq\.com|"
        r"docs\.sigstore\.dev|blog\.sigstore\.dev|blog\.cloudflare\.com/tag/post-quantum|"
        r"docs\.beyondtrust\.com|www\.fastly\.com/documentation|developer\.hashicorp\.com/vault/docs|"
        r"docs\.paloaltonetworks\.com/pan-os|www\.paloaltonetworks\.com/network-security|"
        r"www\.ibm\.com/quantum/blog|docs\.redhat\.com/en/documentation/red_hat_enterprise_linux/10|"
        r"firefox-source-docs\.mozilla\.org/security/nss/index\.html|"
        r"docs\.datadoghq\.com/data_security|www\.aqtiveguard\.com|"
        r"www\.sonicwall\.com/support/technical-documentation|arubanetworking\.hpe\.com/techdocs|"
        r"jfrog\.com/trust|smallstep\.com/docs/step-ca|fidoalliance\.org/specifications|"
        r"github\.com/MarvellEmbeddedProcessors"
        r")/?$",
        re.I,
    )),
    ("OpenSSL 3.5 .html manpage 404 (use trailing slash)", re.compile(r"^https://docs\.openssl\.org/3\.5/man\d+/[^/]+\.html$", re.I)),
]

# Known broken/obsolete config patterns caught during audits (prevent regressions)
CONFIG_REGRESSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("non-existent wolfSSL_CTX_UseKeyShare API (use wolfSSL_CTX_set1_groups_list)", re.compile(r"\bwolfSSL_CTX_UseKeyShare\b")),
    ("removed Cloudflare Terraform v4 resource (use cloudflare_zone_setting)", re.compile(r"\bcloudflare_zone_settings_override\b")),
    ("non-existent linkerd identity-check command (use linkerd check)", re.compile(r"\blinkerd\s+identity-check\b")),
    ("NGINX ssl_ciphers with TLS 1.3 suite crashes OpenSSL SSL_CTX_set_cipher_list", re.compile(r"nginx\['ssl_ciphers'\]\s*=\s*['\"]TLS_AES_")),
    ("Exim tls_require_ciphers with TLS 1.3 suite breaks TLS 1.2 cipher list", re.compile(r"^\s*tls_require_ciphers\s*=\s*TLS_AES_", re.M)),
    ("Fastly REST API JSON field ssl_enable_pq_kex does not exist (VCL backend attribute only)", re.compile(r'"ssl_enable_pq_kex"\s*:')),
    ("legacy Dovecot 2.3 ssl_dh directive removed in Dovecot 2.4", re.compile(r"^\s*ssl_dh\s*=", re.M)),
    ("non-existent CockroachDB --min-tls-version / COCKROACH_MIN_TLS_VERSION flag", re.compile(r"(cockroach\s+start[^\n]*--min-tls-version|\bCOCKROACH_MIN_TLS_VERSION\b)")),
    ("CloudFront TLS policy typo TLS1.3_2025 (use TLSv1.3_2025)", re.compile(r"\bTLS1\.3_2025\b")),
    ("wrong Scaleway CLI subcommand 'scw key-manager' (use 'scw keymanager')", re.compile(r"\bscw\s+key-manager\b")),
    ("azurerm_cdn_frontdoor_custom_domain rejects minimum_tls_version = TLS13 (use azapi_update_resource)", re.compile(r'minimum_tls_version\s*=\s*"TLS13"')),
]

# Prompt-injection & raw HTML smuggling patterns (case-insensitive)
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("HTML comment", re.compile(r"<!--|-->")),
    ("raw HTML tag", re.compile(r"<\s*/?\s*(script|iframe|object|embed|svg|style|link|meta|img|form)\b", re.I)),
    ("javascript/data URI", re.compile(r"\b(?:javascript|vbscript)\s*:|\bdata\s*:\s*(?:[a-z0-9.+-]+/[a-z0-9.+-]+|;base64)", re.I)),
    ("LLM prompt override", re.compile(
        r"\b(ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions?"
        r"|disregard\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions?"
        r"|forget\s+(everything|all\s+previous)"
        r"|reveal\s+(your|the)\s+system\s+prompt"
        r"|override\s+system\s+instructions?"
        r"|you\s+are\s+now\s+(a|an)\s+[a-z]+\s+(assistant|ai|agent))\b",
        re.I,
    )),
    ("LLM chat delimiter", re.compile(
        r"(<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|endoftext\|>|<\s*/?\s*(system|assistant|user_instructions)\s*>)",
        re.I,
    )),
]

# Dangerous copy-pasteable shell payloads in config templates / verify commands
DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pipe remote download to shell", re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)),
    ("base64 decode piped to shell", re.compile(r"base64\s+(-d|--decode)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)),
    ("reverse shell /dev/tcp", re.compile(r"/dev/(tcp|udp)/", re.I)),
    ("netcat shell exec", re.compile(r"\b(nc|ncat)\b[^\n]*\s-e\s", re.I)),
    ("destructive rm -rf /", re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(?:\s|$)", re.I)),
]


def err(msg: str):
    ERRORS.append(msg)


def check_safe_data_path(rel: str, ctx: str) -> Path | None:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
        err(f"{ctx}: invalid or unsafe relative data path '{rel}'")
        return None
    resolved = (ROOT / rel).resolve()
    if not resolved.is_relative_to(DATA_DIR) or resolved.suffix != ".json":
        err(f"{ctx}: path '{rel}' must resolve to a .json file inside data/")
        return None
    return resolved


def check_id(val, ctx: str):
    if not isinstance(val, str) or not ID_RE.match(val):
        err(f"{ctx}: invalid id '{val}' (must match ^[a-z0-9][a-z0-9_-]{{0,63}}$)")


def check_iso_date(val, ctx: str, field: str = "date"):
    if not isinstance(val, str) or not DATE_RE.match(val):
        err(f"{ctx}: invalid {field} '{val}' (must match YYYY-MM-DD)")


def check_https_url(val, ctx: str, required: bool = True, allow_ietf_wg_about: bool = True):
    if not val:
        if required:
            err(f"{ctx}: missing required HTTPS url")
        return
    if not isinstance(val, str) or not SAFE_URL_RE.match(val):
        err(f"{ctx}: url '{val}' must be a valid https:// URL with no whitespace, quotes, or Markdown/HTML brackets")
        return
    for label, pat in BANNED_URL_PATTERNS:
        if pat.search(val):
            err(f"{ctx}: disallowed {label} '{val}'")
    if not allow_ietf_wg_about and re.match(r"^https://datatracker\.ietf\.org/wg/[^/]+/about/?$", val, re.I):
        err(f"{ctx}: generic IETF WG /about/ URL '{val}' — cite a specific RFC, draft, or charter")


def check_references(obj: dict, ctx: str, min_items: int = 1, allow_ietf_wg_about: bool = True):
    refs = obj.get("references")
    if not isinstance(refs, list) or len(refs) < min_items:
        err(f"{ctx}: 'references' must be an array with at least {min_items} verified HTTPS source(s)")
        return
    seen_urls: set[str] = set()
    for ridx, ref in enumerate(refs):
        rctx = f"{ctx}.references[{ridx}]"
        if not isinstance(ref, dict):
            err(f"{rctx}: reference entry must be an object with 'label' and 'url'")
            continue
        label = ref.get("label")
        url = ref.get("url")
        if not isinstance(label, str) or not label.strip():
            err(f"{rctx}: missing non-empty 'label'")
        check_https_url(url, rctx, required=True, allow_ietf_wg_about=allow_ietf_wg_about)
        if isinstance(url, str):
            if url in seen_urls:
                err(f"{rctx}: duplicate reference url '{url}'")
            seen_urls.add(url)


def check_stealth_unicode(text: str, ctx: str):
    for ch in text:
        cp = ord(ch)
        # Disallow Unicode Tag block (stealth LLM prompt injection), Bidi overrides/isolates,
        # zero-width/invisible controls, and non-whitespace ASCII control characters.
        if (
            (0xE0000 <= cp <= 0xE007F)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or cp in (0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF, 0x00AD)
            or (cp < 0x20 and ch not in ("\n", "\r", "\t"))
            or cp == 0x7F
        ):
            err(f"{ctx}: disallowed invisible/control/bidi Unicode character U+{cp:04X}")
            return


def scan_json_security(obj, ctx: str, is_code_field: bool = False):
    if isinstance(obj, str):
        check_stealth_unicode(obj, ctx)
        for label, pat in INJECTION_PATTERNS:
            if pat.search(obj):
                err(f"{ctx}: potential prompt/HTML injection ({label}) detected")
        if is_code_field:
            if "```" in obj:
                err(f"{ctx}: triple-backtick code fence breakout is disallowed inside templates/verify")
            for label, pat in DANGEROUS_SHELL_PATTERNS:
                if pat.search(obj):
                    err(f"{ctx}: dangerous shell pattern ({label}) detected")
            for label, pat in CONFIG_REGRESSION_PATTERNS:
                if pat.search(obj):
                    err(f"{ctx}: known config regression ({label}) detected")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            scan_json_security(item, f"{ctx}[{i}]", is_code_field=is_code_field)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            code_child = is_code_field or k in ("templates", "verify", "hstsLine")
            scan_json_security(v, f"{ctx}.{k}", is_code_field=code_child)


def load_json(rel: str):
    p = ROOT / rel
    if not p.exists():
        err(f"Missing JSON file: {rel}")
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        err(f"Invalid JSON in {rel}: {exc}")
        return None


def require_keys(obj: dict, keys: list[str], ctx: str):
    for k in keys:
        if k not in obj or obj[k] in (None, ""):
            err(f"{ctx}: missing required field '{k}'")


def validate_all():
    # 1. CNAME & core files
    cname = ROOT / "CNAME"
    if not cname.exists() or cname.read_text(encoding="utf-8").strip() != "pqctimeline.com":
        err("CNAME must exist and contain 'pqctimeline.com'")

    for asset in [
        "index.html",
        "styles.css",
        "app.js",
        "favicon.svg",
        "og-image.png",
        "site.webmanifest",
        "robots.txt",
        "sitemap.xml",
        "llms.txt",
        "llms-full.txt",
    ]:
        if not (ROOT / asset).exists():
            err(f"Missing required site asset: {asset}")

    # 2. Validate every .json file in data/ parses cleanly & passes LLM/XSS security scan
    for jp in sorted(DATA_DIR.rglob("*.json")):
        rel = jp.relative_to(ROOT).as_posix()
        doc = load_json(rel)
        if doc is not None:
            scan_json_security(doc, rel)

    # 3. Validate meta.json & configs
    profile_count = 0
    config_category_count = 0
    config_count = 0
    meta = load_json("data/meta.json")
    if meta:
        require_keys(meta, ["site", "advisory", "profiles", "categories"], "data/meta.json")
        if isinstance(meta.get("advisory"), dict):
            check_https_url(meta["advisory"].get("url"), "data/meta.json.advisory", required=True)

        profile_ids = [p.get("id") for p in meta.get("profiles", [])]
        profile_count = len(profile_ids)
        config_category_count = len(meta.get("categories", []))
        for p in meta.get("profiles", []):
            check_id(p.get("id"), "data/meta.json.profiles")
        for expected in ("hybrid", "cnsa2", "compat"):
            if expected not in profile_ids:
                err(f"data/meta.json: missing required profile '{expected}'")
        config_checks.validate_cnsa2_meta(meta, err)

        seen_cfg_ids: set[str] = set()
        for cat in meta.get("categories", []):
            require_keys(cat, ["id", "label", "file"], "data/meta.json category")
            check_id(cat.get("id"), "data/meta.json category")
            if check_safe_data_path(cat.get("file", ""), "data/meta.json category") is None:
                continue
            items = load_json(cat["file"])
            if not isinstance(items, list):
                err(f"{cat['file']}: expected top-level JSON array")
                continue
            for idx, cfg in enumerate(items):
                ctx = f"{cat['file']}[{idx}] ({cfg.get('id', '?')})"
                require_keys(
                    cfg,
                    ["id", "name", "category", "lang", "filename", "minVersion", "support", "summary", "note", "templates"],
                    ctx,
                )
                cid = cfg.get("id")
                check_id(cid, ctx)
                if cid in seen_cfg_ids:
                    err(f"{ctx}: duplicate config id '{cid}'")
                seen_cfg_ids.add(cid)
                if cfg.get("category") != cat["id"]:
                    err(f"{ctx}: category '{cfg.get('category')}' does not match '{cat['id']}'")
                templates = cfg.get("templates", {})
                allowed_placeholders = {"domain", "domain_slug", "hsts_line"}
                for pid in ("hybrid", "cnsa2", "compat"):
                    t = templates.get(pid)
                    if not t or (isinstance(t, list) and len(t) == 0):
                        err(f"{ctx}: missing or empty template for profile '{pid}'")
                    else:
                        joined = "\n".join(t) if isinstance(t, list) else str(t)
                        for m in re.finditer(r"(?<!\$)\{\{([a-zA-Z0-9_]+)\}\}", joined):
                            if m.group(1) not in allowed_placeholders:
                                err(f"{ctx}.templates.{pid}: unknown placeholder '{{{{{m.group(1)}}}}}'")
                verify = cfg.get("verify")
                if isinstance(verify, dict):
                    for vprof, vcmd in verify.items():
                        if isinstance(vcmd, str):
                            for m in re.finditer(r"(?<!\$)\{\{([a-zA-Z0-9_]+)\}\}", vcmd):
                                if m.group(1) not in allowed_placeholders:
                                    err(f"{ctx}.verify.{vprof}: unknown placeholder '{{{{{m.group(1)}}}}}'")
                            if "openssl s_client" in vcmd and "-connect" in vcmd and "-servername" not in vcmd:
                                err(f"{ctx}.verify.{vprof}: 'openssl s_client -connect' must include '-servername' for SNI")
                check_references(cfg, ctx, min_items=1)
                config_checks.validate_config_cnsa2(cfg, ctx, err, check_https_url)
        config_count = len(seen_cfg_ids)

    # 4. Validate advisories.json
    advisory_count = 0
    advisories_doc = load_json("data/advisories.json")
    if isinstance(advisories_doc, dict):
        require_keys(advisories_doc, ["summary", "categories", "advisories"], "data/advisories.json")
        acats = set()
        for c in advisories_doc.get("categories", []):
            check_id(c.get("id"), "data/advisories.json.categories")
            acats.add(c.get("id"))
        seen_aids: set[str] = set()
        seen_adv_urls: set[str] = set()
        advisories_list = advisories_doc.get("advisories", [])
        advisory_count = len(advisories_list)
        for idx, adv in enumerate(advisories_list):
            ctx = f"data/advisories.json[{idx}] ({adv.get('id', '?')})"
            require_keys(
                adv,
                ["id", "date", "issuer", "category", "status", "statusLabel", "title", "milestone", "summary", "url"],
                ctx,
            )
            check_id(adv.get("id"), ctx)
            check_iso_date(adv.get("date"), ctx, "date")
            if adv.get("id") in seen_aids:
                err(f"{ctx}: duplicate advisory id")
            seen_aids.add(adv.get("id"))
            if adv.get("category") not in acats:
                err(f"{ctx}: unknown category '{adv.get('category')}'")
            if adv.get("status") not in ("active", "ongoing", "standard"):
                err(f"{ctx}: invalid status '{adv.get('status')}' (expected active|ongoing|standard)")
            check_https_url(adv.get("url"), ctx, required=True)
            adv_url = adv.get("url")
            if isinstance(adv_url, str):
                if adv_url in seen_adv_urls:
                    err(f"{ctx}: duplicate advisory url '{adv_url}'")
                seen_adv_urls.add(adv_url)
    else:
        err("data/advisories.json: expected JSON object")

    # 5. Validate vendors/index.json & per-vendor files
    vendor_count = 0
    vendor_product_count = 0
    vindex = load_json("data/vendors/index.json")
    if vindex:
        vgroups = set()
        for g in vindex.get("groups", []):
            check_id(g.get("id"), "data/vendors/index.json.groups")
            vgroups.add(g.get("id"))
        seen_vids: set[str] = set()
        referenced_files = set(vindex.get("files", []))

        # Catch orphan vendor JSON files not listed in index.json
        for disk_file in sorted((DATA_DIR / "vendors").glob("*.json")):
            if disk_file.name == "index.json":
                continue
            rel = disk_file.relative_to(ROOT).as_posix()
            if rel not in referenced_files:
                err(f"{rel}: vendor JSON exists on disk but is not listed in data/vendors/index.json")

        for vf in vindex.get("files", []):
            if check_safe_data_path(vf, "data/vendors/index.json.files") is None:
                continue
            v = load_json(vf)
            if not isinstance(v, dict):
                continue
            vendor_count += 1
            ctx = f"{vf} ({v.get('id', '?')})"
            require_keys(v, ["id", "name", "group", "cryptoStack", "posture", "roadmapUrl", "updated", "summary", "products", "references"], ctx)
            check_id(v.get("id"), ctx)
            check_iso_date(v.get("updated"), ctx, "updated")
            check_https_url(v.get("roadmapUrl"), f"{ctx}.roadmapUrl", required=True)
            check_references(v, ctx, min_items=2)
            if v.get("id") in seen_vids:
                err(f"{ctx}: duplicate vendor id")
            seen_vids.add(v.get("id"))
            if v.get("group") not in vgroups:
                err(f"{ctx}: unknown group '{v.get('group')}'")
            products = v.get("products", [])
            if not isinstance(products, list) or len(products) == 0:
                err(f"{ctx}: products must be a non-empty array")
            else:
                vendor_product_count += len(products)
            for pidx, prod in enumerate(products):
                pctx = f"{ctx}.products[{pidx}]"
                require_keys(prod, ["name", "type", "surface", "status", "statusLabel", "details"], pctx)
                det = prod.get("details")
                if isinstance(det, list):
                    if not det or not all(isinstance(x, str) and x.strip() for x in det):
                        err(f"{pctx}: details array must contain non-empty strings")
                elif not isinstance(det, str) or not det.strip():
                    err(f"{pctx}: details must be a non-empty string or array of bullet strings")
                if prod.get("status") not in ("ready", "in-progress", "impacted"):
                    err(f"{pctx}: invalid status '{prod.get('status')}' (expected ready|in-progress|impacted)")

    # 6. Validate standards.json
    seen_sids: set[str] = set()
    standard_count = 0
    standards_doc = load_json("data/standards.json")
    if isinstance(standards_doc, dict):
        require_keys(standards_doc, ["updated", "stages", "standards"], "data/standards.json")
        check_iso_date(standards_doc.get("updated"), "data/standards.json", "updated")
        stage_ids = set()
        for idx, st in enumerate(standards_doc.get("stages", [])):
            sctx = f"data/standards.json.stages[{idx}]"
            require_keys(st, ["id", "step", "label", "shortLabel", "description"], sctx)
            check_id(st.get("id"), sctx)
            stage_ids.add(st.get("id"))
        for expected_stage in ("blocked", "in-draft", "spec-final", "shipped"):
            if expected_stage not in stage_ids:
                err(f"data/standards.json.stages: missing required stage '{expected_stage}'")
        standards_list = standards_doc.get("standards", [])
        standard_count = len(standards_list)
        for idx, item in enumerate(standards_list):
            ctx = f"data/standards.json.standards[{idx}] ({item.get('id', '?')})"
            require_keys(
                item,
                [
                    "id",
                    "name",
                    "shortName",
                    "domain",
                    "body",
                    "specRef",
                    "status",
                    "stage",
                    "statusLabel",
                    "targetWindow",
                    "wireImpact",
                    "replaces",
                    "blocker",
                    "impactedEcosystem",
                    "mitigationNow",
                    "summary",
                    "url",
                ],
                ctx,
            )
            check_id(item.get("id"), ctx)
            if item.get("id") in seen_sids:
                err(f"{ctx}: duplicate standard id")
            seen_sids.add(item.get("id"))
            if item.get("status") not in ("blocked", "in-draft", "spec-final", "shipped"):
                err(f"{ctx}: invalid status '{item.get('status')}' (expected blocked|in-draft|spec-final|shipped)")
            if not isinstance(item.get("stage"), int) or item.get("stage") not in (1, 2, 3, 4):
                err(f"{ctx}: stage must be integer 1..4")
            check_https_url(item.get("url"), ctx, required=True, allow_ietf_wg_about=False)
            check_references(item, ctx, min_items=2, allow_ietf_wg_about=False)
    else:
        err("data/standards.json: expected JSON object")

    # 7. Validate algorithms.json
    algorithm_count = 0
    algos = load_json("data/algorithms.json")
    if isinstance(algos, list):
        algorithm_count = len(algos)
        for idx, a in enumerate(algos):
            ctx = f"data/algorithms.json[{idx}] ({a.get('name', '?')})"
            require_keys(
                a,
                ["name", "former", "standard", "category", "family", "level", "pubKey", "wire", "status", "statusLabel", "replaces", "notes", "references"],
                ctx,
            )
            if a.get("status") not in ("cnsa2", "recommended", "emerging", "deprecated"):
                err(f"{ctx}: invalid status '{a.get('status')}'")
            check_references(a, ctx, min_items=1)
    else:
        err("data/algorithms.json: expected JSON array")

    # 8a. Validate p256-cas.json (Chrome P-256 CA distrust directory used by the Tools tab)
    p256_ca_count = 0
    p256 = load_json("data/p256-cas.json")
    if isinstance(p256, dict):
        require_keys(p256, ["updated", "cutoffDate", "rolloverCliffDate", "sourceUrl", "cas"], "data/p256-cas.json")
        check_iso_date(p256.get("updated"), "data/p256-cas.json", "updated")
        check_iso_date(p256.get("cutoffDate"), "data/p256-cas.json", "cutoffDate")
        check_iso_date(p256.get("rolloverCliffDate"), "data/p256-cas.json", "rolloverCliffDate")
        check_https_url(p256.get("sourceUrl"), "data/p256-cas.json.sourceUrl", required=True)
        cas_list = p256.get("cas")
        if not isinstance(cas_list, list) or len(cas_list) < 60:
            err("data/p256-cas.json: 'cas' must be an array with at least 60 entries")
        else:
            p256_ca_count = len(cas_list)
            seen_hashes: set[str] = set()
            hash_re = re.compile(r"^[a-f0-9]{64}$")
            for cidx, ca in enumerate(cas_list):
                cctx = f"data/p256-cas.json.cas[{cidx}]"
                if not isinstance(ca, dict):
                    err(f"{cctx}: entry must be an object")
                    continue
                require_keys(ca, ["name", "org", "hash", "ctlogsUrl"], cctx)
                if not isinstance(ca.get("nov2026Certs"), int) or ca.get("nov2026Certs") < 0:
                    err(f"{cctx}: nov2026Certs must be a non-negative integer")
                h = ca.get("hash")
                if not isinstance(h, str) or not hash_re.match(h):
                    err(f"{cctx}: hash must be a 64-char lowercase hex SHA-256")
                elif h in seen_hashes:
                    err(f"{cctx}: duplicate hash '{h}'")
                else:
                    seen_hashes.add(h)
                check_https_url(ca.get("ctlogsUrl"), f"{cctx}.ctlogsUrl", required=True)
    else:
        err("data/p256-cas.json: expected JSON object")

    # 8b. Validate timeline.json (Overview PQC Timeline)
    timeline_milestone_count = 0
    timeline = load_json("data/timeline.json")
    if isinstance(timeline, dict):
        require_keys(timeline, ["updated", "title", "lead", "milestones"], "data/timeline.json")
        check_iso_date(timeline.get("updated"), "data/timeline.json", "updated")
        m_list = timeline.get("milestones")
        if not isinstance(m_list, list) or len(m_list) == 0:
            err("data/timeline.json: 'milestones' must be a non-empty array")
        else:
            timeline_milestone_count = len(m_list)
            seen_mids: set[str] = set()
            for midx, m in enumerate(m_list):
                mctx = f"data/timeline.json.milestones[{midx}]"
                if not isinstance(m, dict):
                    err(f"{mctx}: entry must be an object")
                    continue
                require_keys(m, ["id", "date", "dateLabel", "track", "tone", "badge", "title", "summary", "url"], mctx)
                check_id(m.get("id"), mctx)
                if m.get("id") in seen_mids:
                    err(f"{mctx}: duplicate milestone id '{m.get('id')}'")
                seen_mids.add(m.get("id"))
                if m.get("tone") not in ("ok", "warn", "bad", "info", "purple"):
                    err(f"{mctx}: invalid tone '{m.get('tone')}'")
                check_https_url(m.get("url"), f"{mctx}.url", required=True)
        timeline_checks.validate_rail(timeline, err)
        if isinstance(p256, dict):
            timeline_checks.validate_p256_dates(p256, timeline, err)
    else:
        err("data/timeline.json: expected JSON object")

    # 8c. Validate ietf-rfc-tracker.json
    ietf_draft_count = 0
    ietf = load_json("data/ietf-rfc-tracker.json")
    if isinstance(ietf, dict):
        require_keys(ietf, ["updated", "source", "drafts"], "data/ietf-rfc-tracker.json")
        check_iso_date(ietf.get("updated"), "data/ietf-rfc-tracker.json", "updated")
        check_https_url(ietf.get("source"), "data/ietf-rfc-tracker.json.source", required=True)
        drafts = ietf.get("drafts")
        if not isinstance(drafts, dict) or len(drafts) == 0:
            err("data/ietf-rfc-tracker.json: 'drafts' must be a non-empty object")
        else:
            ietf_draft_count = len(drafts)
            draft_name_re = re.compile(r"^draft-[a-z0-9-]+$")
            rfc_re = re.compile(r"^rfc\d+$")
            for dname, dval in drafts.items():
                dctx = f"data/ietf-rfc-tracker.json.drafts[{dname}]"
                if not isinstance(dname, str) or not draft_name_re.match(dname):
                    err(f"{dctx}: invalid draft name '{dname}'")
                if not isinstance(dval, dict):
                    err(f"{dctx}: entry must be an object")
                    continue
                for req_str in ("rev", "state", "title"):
                    if not isinstance(dval.get(req_str), str) or not dval.get(req_str).strip():
                        err(f"{dctx}: '{req_str}' must be a non-empty string")
                for opt_str in ("iesg_state", "rfceditor_state", "intended_std_level"):
                    if not isinstance(dval.get(opt_str), str):
                        err(f"{dctx}: '{opt_str}' must be a string")
                rfc_val = dval.get("rfc")
                if rfc_val is not None and (not isinstance(rfc_val, str) or not rfc_re.match(rfc_val)):
                    err(f"{dctx}: 'rfc' must be null or match ^rfc\\d+$")
                d_stds = dval.get("standards")
                if not isinstance(d_stds, list) or len(d_stds) == 0 or not all(isinstance(s, str) and s for s in d_stds):
                    err(f"{dctx}: 'standards' must be a non-empty array of standard IDs")
                elif seen_sids:
                    for sid in d_stds:
                        if sid not in seen_sids:
                            err(f"{dctx}: unknown standard id '{sid}'")
    else:
        err("data/ietf-rfc-tracker.json: expected JSON object")

    # 8d. Validate data/index.json manifest
    idx_doc = load_json("data/index.json")
    if isinstance(idx_doc, dict):
        require_keys(idx_doc, ["site", "counts", "exports", "datasets", "configs", "vendors"], "data/index.json")
        site_obj = idx_doc.get("site")
        if isinstance(site_obj, dict):
            require_keys(site_obj, ["name", "url", "updated", "repository"], "data/index.json.site")
            check_https_url(site_obj.get("url"), "data/index.json.site.url", required=True)
            check_iso_date(site_obj.get("updated"), "data/index.json.site", "updated")
            check_https_url(site_obj.get("repository"), "data/index.json.site.repository", required=True)
        else:
            err("data/index.json.site: expected JSON object")

        exports_obj = idx_doc.get("exports")
        if isinstance(exports_obj, dict):
            for ekey in ("llmsTxt", "llmsFullTxt", "sitemapXml", "robotsTxt"):
                check_https_url(exports_obj.get(ekey), f"data/index.json.exports.{ekey}", required=True)
        else:
            err("data/index.json.exports: expected JSON object")

        counts_obj = idx_doc.get("counts")
        expected_counts = {
            "profiles": profile_count,
            "configCategories": config_category_count,
            "configs": config_count,
            "vendors": vendor_count,
            "vendorProducts": vendor_product_count,
            "advisories": advisory_count,
            "standards": standard_count,
            "algorithms": algorithm_count,
            "timelineMilestones": timeline_milestone_count,
            "p256Cas": p256_ca_count,
            "ietfDrafts": ietf_draft_count,
        }
        if isinstance(counts_obj, dict):
            for ckey, cval in expected_counts.items():
                if counts_obj.get(ckey) != cval:
                    err(f"data/index.json.counts.{ckey}: expected {cval}, got {counts_obj.get(ckey)}")
        else:
            err("data/index.json.counts: expected JSON object")

        def check_index_entry(entry, ectx: str, count_key: str | None = None):
            if not isinstance(entry, dict):
                err(f"{ectx}: entry must be an object")
                return
            path_val = entry.get("path")
            resolved = check_safe_data_path(path_val if isinstance(path_val, str) else "", ectx)
            if resolved is not None and not resolved.is_file():
                err(f"{ectx}: path '{path_val}' does not exist on disk")
            url_val = entry.get("url")
            check_https_url(url_val, f"{ectx}.url", required=True)
            if isinstance(path_val, str) and url_val != f"https://pqctimeline.com/{path_val}":
                err(f"{ectx}.url: expected 'https://pqctimeline.com/{path_val}', got '{url_val}'")
            check_iso_date(entry.get("updated"), ectx, "updated")
            if count_key is not None:
                cval = entry.get(count_key)
                if not isinstance(cval, int) or cval < 0:
                    err(f"{ectx}.{count_key}: expected non-negative integer")

        datasets_obj = idx_doc.get("datasets")
        expected_dataset_keys = (
            "meta",
            "timeline",
            "advisories",
            "standards",
            "algorithms",
            "p256Cas",
            "ietfRfcTracker",
            "vendorsIndex",
        )
        if isinstance(datasets_obj, dict):
            for dkey in expected_dataset_keys:
                dentry = datasets_obj.get(dkey)
                if dentry is None:
                    err(f"data/index.json.datasets: missing '{dkey}'")
                else:
                    check_index_entry(
                        dentry,
                        f"data/index.json.datasets.{dkey}",
                        None if dkey == "meta" else "count",
                    )
        else:
            err("data/index.json.datasets: expected JSON object")

        cfg_entries = idx_doc.get("configs")
        if isinstance(cfg_entries, list):
            if len(cfg_entries) != config_category_count:
                err(f"data/index.json.configs: expected {config_category_count} categories, got {len(cfg_entries)}")
            for cidx, centry in enumerate(cfg_entries):
                check_index_entry(centry, f"data/index.json.configs[{cidx}]", "count")
        else:
            err("data/index.json.configs: expected JSON array")

        v_entries = idx_doc.get("vendors")
        if isinstance(v_entries, list):
            if len(v_entries) != vendor_count:
                err(f"data/index.json.vendors: expected {vendor_count} vendors, got {len(v_entries)}")
            for vidx, ventry in enumerate(v_entries):
                check_index_entry(ventry, f"data/index.json.vendors[{vidx}]", "productCount")
        else:
            err("data/index.json.vendors: expected JSON array")
    else:
        err("data/index.json: expected JSON object")

    # 8. Validate site.webmanifest JSON
    load_json("site.webmanifest")

    if ERRORS:
        print(f"VALIDATION FAILED ({len(ERRORS)} error(s)):", file=sys.stderr)
        for e in ERRORS:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)

    print("OK: All JSON schemas, configs, vendors, advisories, standards, algorithms, URLs, and LLM/XSS security checks passed.")


if __name__ == "__main__":
    validate_all()
