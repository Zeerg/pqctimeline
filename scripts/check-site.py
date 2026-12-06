#!/usr/bin/env python3
"""
Verify that every local asset referenced by staged index.html, sitemap.xml, and
llms.txt exists inside the staged site directory (default: _site).
Uses Python stdlib only.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

SITE_ORIGIN = "pqctimeline.com"
IGNORED_SCHEMES = {"mailto", "tel", "javascript", "data"}
LLMS_URL_RE = re.compile(r"https://pqctimeline\.com(?:/[^\s<>\"'\)\]]*)?")
TRAILING_PUNCT = ").,;>\"':"


class HtmlAssetParser(HTMLParser):
    """Collect raw src and href attribute values from HTML elements."""

    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name.lower() in ("src", "href") and value is not None:
                self.refs.append(value)


def normalize_path(url_path: str) -> str:
    """Map URL path (including '/') to a relative file path inside site_dir."""
    rel = unquote(url_path).lstrip("/")
    return rel if rel else "index.html"


def normalize_html_ref(raw_ref: str) -> str | None:
    """Return a relative local path for same-site/relative HTML refs, or None if ignored."""
    ref = raw_ref.strip()
    if not ref or ref.startswith("#"):
        return None

    parsed = urlsplit(ref)
    scheme = parsed.scheme.lower()
    if scheme in IGNORED_SCHEMES:
        return None

    if scheme in ("http", "https") or parsed.netloc:
        if scheme == "https" and parsed.netloc.lower() == SITE_ORIGIN:
            return normalize_path(parsed.path)
        return None

    if not parsed.path:
        return None
    return normalize_path(parsed.path)


def normalize_same_site_url(raw_url: str) -> str | None:
    """Return relative local path if raw_url is on https://pqctimeline.com, else None."""
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme.lower() == "https" and parsed.netloc.lower() == SITE_ORIGIN:
        return normalize_path(parsed.path)
    return None


def asset_exists(site_root: Path, rel_path: str) -> bool:
    """Return True if rel_path exists inside site_root as a file or dir/index.html."""
    target = (site_root / rel_path).resolve()
    if not target.is_relative_to(site_root):
        return False
    if target.is_file():
        return True
    if target.is_dir() and (target / "index.html").is_file():
        return True
    return False


def check_index_html(site_root: Path) -> tuple[int, list[str]]:
    index_path = site_root / "index.html"
    if not index_path.is_file():
        return 0, [f"index.html: staged file not found at {index_path}"]

    parser = HtmlAssetParser()
    parser.feed(index_path.read_text(encoding="utf-8"))
    parser.close()

    checked = 0
    errors: list[str] = []
    for raw_ref in parser.refs:
        rel_path = normalize_html_ref(raw_ref)
        if rel_path is None:
            continue
        checked += 1
        if not asset_exists(site_root, rel_path):
            errors.append(f"index.html: missing local asset '{rel_path}' (from '{raw_ref}')")
    return checked, errors


def check_sitemap_xml(site_root: Path) -> tuple[int, list[str]]:
    sitemap_path = site_root / "sitemap.xml"
    if not sitemap_path.is_file():
        return 0, [f"sitemap.xml: staged file not found at {sitemap_path}"]

    try:
        tree = ET.parse(sitemap_path)
    except ET.ParseError as exc:
        return 0, [f"sitemap.xml: XML parse error: {exc}"]

    checked = 0
    errors: list[str] = []
    for elem in tree.getroot().iter():
        if elem.tag == "loc" or elem.tag.endswith("}loc"):
            raw_url = (elem.text or "").strip()
            rel_path = normalize_same_site_url(raw_url)
            if rel_path is None:
                continue
            checked += 1
            if not asset_exists(site_root, rel_path):
                errors.append(f"sitemap.xml: missing local asset '{rel_path}' (from '{raw_url}')")
    return checked, errors


def check_llms_txt(site_root: Path) -> tuple[int, list[str]]:
    llms_path = site_root / "llms.txt"
    if not llms_path.is_file():
        return 0, [f"llms.txt: staged file not found at {llms_path}"]

    text = llms_path.read_text(encoding="utf-8")
    checked = 0
    errors: list[str] = []
    for match in LLMS_URL_RE.findall(text):
        cleaned = match.rstrip(TRAILING_PUNCT)
        rel_path = normalize_same_site_url(cleaned)
        if rel_path is None:
            continue
        checked += 1
        if not asset_exists(site_root, rel_path):
            errors.append(f"llms.txt: missing local asset '{rel_path}' (from '{cleaned}')")
    return checked, errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify staged static site references resolve inside site_dir."
    )
    parser.add_argument(
        "site_dir",
        nargs="?",
        default="_site",
        help="Path to staged static site directory (default: _site)",
    )
    args = parser.parse_args()

    site_root = Path(args.site_dir).resolve()
    if not site_root.is_dir():
        print(f"ERROR: staged site directory does not exist: {site_root}", file=sys.stderr)
        return 1

    idx_count, idx_errors = check_index_html(site_root)
    map_count, map_errors = check_sitemap_xml(site_root)
    llms_count, llms_errors = check_llms_txt(site_root)

    all_errors = idx_errors + map_errors + llms_errors
    total_checked = idx_count + map_count + llms_count

    if all_errors:
        print(
            f"ERROR: {len(all_errors)} missing or invalid local asset reference(s) in {args.site_dir}:",
            file=sys.stderr,
        )
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"check-site.py: OK — verified {total_checked} local asset references "
        f"(index.html: {idx_count}, sitemap.xml: {map_count}, llms.txt: {llms_count}) "
        f"in {args.site_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
