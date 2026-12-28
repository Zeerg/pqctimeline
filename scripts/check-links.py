#!/usr/bin/env python3
"""
Check all primary https:// references across data/**/*.json for broken links.
Uses Python stdlib only (no pip dependencies). Classifies results into:
  - broken: HTTP 404/410, DNS/TLS/connection failures, or 5xx errors
  - warn:   HTTP 403/429 (often bot/WAF protection, not necessarily dead)
  - ok:     HTTP 2xx (and 3xx that resolve to 2xx; skips informational 1xx such as 103 Early Hints)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(os.environ.get("PQCTIMELINE_ROOT") or Path(__file__).resolve().parent.parent).resolve()
DATA_DIR = (ROOT / "data").resolve()
URL_RE = re.compile(r"^https://[^\s\"'<>()\[\]]+$")

USER_AGENT = (
    "Mozilla/5.0 (compatible; pqctimeline-linkcheck/1.0; "
    "+https://github.com/Zeerg/pqctimeline)"
)


def extract_urls(obj, rel_path: str, url_sources: dict[str, set[str]]):
    if isinstance(obj, str):
        if URL_RE.match(obj):
            url_sources[obj].add(rel_path)
    elif isinstance(obj, list):
        for item in obj:
            extract_urls(item, rel_path, url_sources)
    elif isinstance(obj, dict):
        for v in obj.values():
            extract_urls(v, rel_path, url_sources)


def collect_all_urls(skip_p256_ca_pages: bool = True) -> dict[str, list[str]]:
    url_sources: dict[str, set[str]] = defaultdict(set)
    for jp in sorted(DATA_DIR.rglob("*.json")):
        rel = jp.relative_to(ROOT).as_posix()
        try:
            doc = json.loads(jp.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"WARN: failed to parse {rel}: {exc}", file=sys.stderr)
            continue
        if skip_p256_ca_pages and rel == "data/p256-cas.json" and isinstance(doc, dict):
            # Check the primary audit sourceUrl; skip 64 per-CA ctlogs.dev pages to avoid rate limits.
            src = doc.get("sourceUrl")
            if isinstance(src, str) and URL_RE.match(src):
                url_sources[src].add(rel)
            continue
        extract_urls(doc, rel, url_sources)
    return {u: sorted(paths) for u, paths in sorted(url_sources.items())}


class HostLimiter:
    """Limits concurrent requests and adds a small gap per hostname."""

    def __init__(self, gap_sec: float = 0.25):
        self.gap = gap_sec
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    def wait(self, host: str):
        while True:
            with self._lock:
                now = time.monotonic()
                prev = self._last.get(host, 0.0)
                wait_for = (prev + self.gap) - now
                if wait_for <= 0:
                    self._last[host] = now
                    return
            time.sleep(min(wait_for, 0.5))


MAX_INFORMATIONAL_RESPONSES = 16


class _Skip1xxHTTPResponse(http.client.HTTPResponse):
    """Skip informational 1xx responses (e.g., 103 Early Hints, RFC 8297) until the final status line."""

    def _read_status(self):
        for _ in range(MAX_INFORMATIONAL_RESPONSES):
            version, status, reason = super()._read_status()
            if 100 <= status < 200 and status != http.client.SWITCHING_PROTOCOLS:
                http.client._read_headers(self.fp)
                continue
            return version, status, reason
        raise http.client.HTTPException(f"Too many informational 1xx responses (> {MAX_INFORMATIONAL_RESPONSES})")


class _Skip1xxHTTPConnection(http.client.HTTPConnection):
    response_class = _Skip1xxHTTPResponse


class _Skip1xxHTTPSConnection(http.client.HTTPSConnection):
    response_class = _Skip1xxHTTPResponse


class _Skip1xxHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_Skip1xxHTTPConnection, req)


class _Skip1xxHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(
            _Skip1xxHTTPSConnection,
            req,
            context=self._context,
            check_hostname=self._check_hostname,
        )


def check_one(url: str, limiter: HostLimiter, timeout: float = 15.0) -> dict:
    host = urllib.parse.urlsplit(url).hostname or ""
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _Skip1xxHTTPHandler(),
        _Skip1xxHTTPSHandler(context=ctx),
    )

    def attempt(method: str, use_range: bool = True) -> tuple[int | None, str, str]:
        limiter.wait(host)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8",
        }
        if method == "GET" and use_range:
            headers["Range"] = "bytes=0-4095"
        req = urllib.request.Request(url, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                code = resp.getcode()
                final_url = resp.geturl()
                return code, final_url, ""
        except urllib.error.HTTPError as e:
            return e.code, e.geturl() or url, f"HTTP {e.code} {e.reason}"
        except urllib.error.URLError as e:
            return None, url, f"URLError: {e.reason}"
        except TimeoutError:
            return None, url, "Timeout"
        except Exception as e:
            return None, url, f"{type(e).__name__}: {e}"

    code, final_url, err = attempt("HEAD")
    # Many docs sites reject HEAD (405/403/501/400) or hang on HEAD; retry with GET.
    if code is None or code in (400, 403, 404, 405, 406, 500, 501, 502, 503):
        code2, final2, err2 = attempt("GET", use_range=True)
        if code2 is None and "timed out" in err2.lower():
            code2, final2, err2 = attempt("GET", use_range=False)
        if code2 is not None and (code is None or (200 <= code2 < 400) or code in (400, 405, 501)):
            code, final_url, err = code2, final2, err2

    if code is not None and 200 <= code < 300:
        status = "ok"
    elif code in (401, 403, 429):
        status = "warn"
    else:
        status = "broken"

    return {
        "url": url,
        "status": status,
        "code": code,
        "finalUrl": final_url if final_url != url else "",
        "error": err,
    }


def render_markdown(results: list[dict], url_sources: dict[str, list[str]]) -> str:
    broken = [r for r in results if r["status"] == "broken"]
    warns = [r for r in results if r["status"] == "warn"]
    ok = [r for r in results if r["status"] == "ok"]
    lines = [
        "# Link Check Report",
        "",
        f"- Checked: **{len(results)}** unique `https://` references across `data/`",
        f"- OK (2xx): **{len(ok)}**",
        f"- Broken (404 / 5xx / unreachable): **{len(broken)}**",
        f"- Bot-blocked / Rate-limited (401/403/429, manual spot-check): **{len(warns)}**",
        "",
    ]
    if broken:
        lines.extend([
            "## Broken Links",
            "",
            "| Status | URL | Files | Error |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for r in broken:
            files = ", ".join(f"`{f}`" for f in url_sources.get(r["url"], []))
            code = str(r["code"]) if r["code"] is not None else "ERR"
            lines.append(f"| `{code}` | {r['url']} | {files} | {r['error']} |")
        lines.append("")
    else:
        lines.append("No broken links found.")
        lines.append("")

    if warns:
        lines.extend([
            "<details>",
            f"<summary>Bot-blocked / Rate-limited URLs ({len(warns)}) — usually WAF/Cloudflare, not dead</summary>",
            "",
            "| Status | URL | Files |",
            "| :--- | :--- | :--- |",
        ])
        for r in warns:
            files = ", ".join(f"`{f}`" for f in url_sources.get(r["url"], []))
            lines.append(f"| `{r['code']}` | {r['url']} | {files} |")
        lines.extend(["", "</details>", ""])
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Check primary https:// links in data/**/*.json")
    ap.add_argument("--workers", type=int, default=16, help="Concurrent worker threads (default: 16)")
    ap.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds")
    ap.add_argument("--json", dest="json_out", help="Write JSON report to path")
    ap.add_argument("--markdown", dest="md_out", help="Write Markdown report to path")
    ap.add_argument("--fail-on-broken", action="store_true", help="Exit 1 if any broken links are found")
    args = ap.parse_args()

    url_sources = collect_all_urls()
    urls = list(url_sources.keys())
    limiter = HostLimiter(gap_sec=0.25)
    t0 = time.monotonic()

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(check_one, u, limiter, args.timeout): u for u in urls}
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            res["files"] = url_sources.get(res["url"], [])
            results.append(res)

    results.sort(key=lambda r: ({"broken": 0, "warn": 1, "ok": 2}[r["status"]], r["url"]))
    elapsed = time.monotonic() - t0
    broken = [r for r in results if r["status"] == "broken"]
    warns = [r for r in results if r["status"] == "warn"]
    ok = [r for r in results if r["status"] == "ok"]

    print(
        f"Checked {len(results)} URLs in {elapsed:.1f}s: "
        f"{len(ok)} ok, {len(broken)} broken, {len(warns)} warn (401/403/429)"
    )
    for r in broken:
        print(f"  BROKEN [{r['code'] or 'ERR'}] {r['url']} ({', '.join(r['files'])}) — {r['error']}")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {"checked": len(results), "ok": len(ok), "broken": len(broken), "warn": len(warns), "results": results},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(results, url_sources), encoding="utf-8")

    if args.fail_on_broken and broken:
        sys.exit(1)


if __name__ == "__main__":
    main()
