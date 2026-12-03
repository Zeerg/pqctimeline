#!/usr/bin/env python3
"""
Schema, JSON integrity, asset reference, and CNAME validator for pqctimeline.com.
Exits non-zero on any lint or data error.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ERRORS: list[str] = []


def err(msg: str):
    ERRORS.append(msg)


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

    # 2. Validate every .json file in data/ parses cleanly
    for jp in sorted((ROOT / "data").rglob("*.json")):
        rel = jp.relative_to(ROOT).as_posix()
        load_json(rel)

    # 3. Validate meta.json & configs
    meta = load_json("data/meta.json")
    if meta:
        require_keys(meta, ["site", "advisory", "profiles", "categories"], "data/meta.json")
        profile_ids = [p.get("id") for p in meta.get("profiles", [])]
        for expected in ("hybrid", "cnsa2", "compat"):
            if expected not in profile_ids:
                err(f"data/meta.json: missing required profile '{expected}'")

        seen_cfg_ids: set[str] = set()
        for cat in meta.get("categories", []):
            require_keys(cat, ["id", "label", "file"], "data/meta.json category")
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
                if cid in seen_cfg_ids:
                    err(f"{ctx}: duplicate config id '{cid}'")
                seen_cfg_ids.add(cid)
                if cfg.get("category") != cat["id"]:
                    err(f"{ctx}: category '{cfg.get('category')}' does not match '{cat['id']}'")
                templates = cfg.get("templates", {})
                for pid in ("hybrid", "cnsa2", "compat"):
                    t = templates.get(pid)
                    if not t or (isinstance(t, list) and len(t) == 0):
                        err(f"{ctx}: missing or empty template for profile '{pid}'")

    # 4. Validate trackers.json
    trackers = load_json("data/trackers.json")
    if trackers:
        group_ids = {g.get("id") for g in trackers.get("groups", [])}
        seen_tids: set[str] = set()
        for idx, item in enumerate(trackers.get("items", [])):
            ctx = f"data/trackers.json[{idx}] ({item.get('id', '?')})"
            require_keys(
                item,
                ["id", "name", "group", "stack", "tlsKex", "tlsKexLabel", "signaturesLabel", "status", "statusLabel", "action", "notes"],
                ctx,
            )
            if item.get("id") in seen_tids:
                err(f"{ctx}: duplicate tracker id")
            seen_tids.add(item.get("id"))
            if item.get("group") not in group_ids:
                err(f"{ctx}: unknown group '{item.get('group')}'")
            if item.get("status") not in ("default", "ready", "legacy"):
                err(f"{ctx}: invalid status '{item.get('status')}' (expected default|ready|legacy)")

    # 5. Validate vendors/index.json & per-vendor files
    vindex = load_json("data/vendors/index.json")
    if vindex:
        vgroups = {g.get("id") for g in vindex.get("groups", [])}
        seen_vids: set[str] = set()
        referenced_files = set(vindex.get("files", []))

        # Catch orphan vendor JSON files not listed in index.json
        for disk_file in sorted((ROOT / "data" / "vendors").glob("*.json")):
            if disk_file.name == "index.json":
                continue
            rel = disk_file.relative_to(ROOT).as_posix()
            if rel not in referenced_files:
                err(f"{rel}: vendor JSON exists on disk but is not listed in data/vendors/index.json")

        for vf in vindex.get("files", []):
            v = load_json(vf)
            if not isinstance(v, dict):
                continue
            ctx = f"{vf} ({v.get('id', '?')})"
            require_keys(v, ["id", "name", "group", "cryptoStack", "posture", "updated", "summary", "products"], ctx)
            if v.get("id") in seen_vids:
                err(f"{ctx}: duplicate vendor id")
            seen_vids.add(v.get("id"))
            if v.get("group") not in vgroups:
                err(f"{ctx}: unknown group '{v.get('group')}'")
            products = v.get("products", [])
            if not isinstance(products, list) or len(products) == 0:
                err(f"{ctx}: products must be a non-empty array")
            for pidx, prod in enumerate(products):
                pctx = f"{ctx}.products[{pidx}]"
                require_keys(prod, ["name", "type", "surface", "status", "statusLabel", "details"], pctx)
                if prod.get("status") not in ("ready", "in-progress", "impacted"):
                    err(f"{pctx}: invalid status '{prod.get('status')}' (expected ready|in-progress|impacted)")

    # 6. Validate algorithms.json
    algos = load_json("data/algorithms.json")
    if isinstance(algos, list):
        for idx, a in enumerate(algos):
            ctx = f"data/algorithms.json[{idx}] ({a.get('name', '?')})"
            require_keys(
                a,
                ["name", "former", "standard", "category", "family", "level", "pubKey", "wire", "status", "statusLabel", "replaces", "notes"],
                ctx,
            )
            if a.get("status") not in ("cnsa2", "recommended", "emerging", "deprecated"):
                err(f"{ctx}: invalid status '{a.get('status')}'")
    else:
        err("data/algorithms.json: expected JSON array")

    # 7. Validate site.webmanifest JSON
    load_json("site.webmanifest")

    if ERRORS:
        print(f"VALIDATION FAILED ({len(ERRORS)} error(s)):", file=sys.stderr)
        for e in ERRORS:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)

    print("OK: All JSON schemas, configs, trackers, vendors, algorithms, and site assets validated cleanly.")


if __name__ == "__main__":
    validate_all()
