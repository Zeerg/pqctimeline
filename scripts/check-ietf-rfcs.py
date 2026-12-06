#!/usr/bin/env python3
"""
Daily IETF Internet-Draft / RFC status tracker for pqctimeline.com.

Discovers every IETF Datatracker draft URL (https://datatracker.ietf.org/doc/draft-*/)
in data/standards.json, queries the official IETF Datatracker JSON API for live state,
IESG state, RFC Editor state, revision, and RFC publication number, and compares against
data/ietf-rfc-tracker.json.

When a draft moves stages (e.g. IETF Last Call, IESG Evaluation, RFC Ed Queue, AUTH48,
Stream Hold lifted, Expired, or RFC Published):
  - Updates data/ietf-rfc-tracker.json
  - If published as an RFC (and verified HTTP 200), auto-updates draft URLs in
    data/standards.json to https://datatracker.ietf.org/doc/html/rfcNNNN
  - Writes JSON and Markdown reports for the GitHub Action to open/update a PR.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STANDARDS_PATH = ROOT / "data" / "standards.json"
TRACKER_PATH = ROOT / "data" / "ietf-rfc-tracker.json"

DRAFT_URL_RE = re.compile(r"^https://datatracker\.ietf\.org/doc/(draft-[a-z0-9-]+)/?$", re.I)
RFC_DOC_RE = re.compile(r"/api/v1/doc/document/(rfc\d+)/?$", re.I)
USER_AGENT = "pqctimeline-rfc-tracker/1.0 (+https://pqctimeline.com)"


def fetch_json(url: str, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_http_200(url: str, timeout: int = 15) -> bool:
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return True
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (403, 405):
                continue
            return False
        except Exception:
            return False
    return False


def discover_tracked_drafts(standards_doc: dict) -> dict[str, list[str]]:
    """Return {draft_name: [standard_ids...]} from data/standards.json."""
    drafts: dict[str, set[str]] = {}
    for std in standards_doc.get("standards", []):
        sid = std.get("id", "unknown")
        urls = [std.get("url", "")] + [r.get("url", "") for r in std.get("references", []) if isinstance(r, dict)]
        for u in urls:
            if not isinstance(u, str):
                continue
            m = DRAFT_URL_RE.match(u.strip())
            if m:
                name = m.group(1).lower()
                drafts.setdefault(name, set()).add(sid)
    return {k: sorted(v) for k, v in sorted(drafts.items())}


def fetch_draft_status(name: str) -> dict:
    doc = fetch_json(f"https://datatracker.ietf.org/doc/{name}/doc.json")
    state = doc.get("state") or ""
    iesg_state = doc.get("iesg_state") or ""
    rfceditor_state = doc.get("rfceditor_state") or ""
    rev = str(doc.get("rev") or "")
    rfc_num = None

    if state == "RFC" or iesg_state == "RFC Published":
        try:
            rel = fetch_json(
                f"https://datatracker.ietf.org/api/v1/doc/relateddocument/"
                f"?source__name={name}&relationship__slug=became_rfc&format=json"
            )
            for obj in rel.get("objects", []):
                target = obj.get("target", "")
                m = RFC_DOC_RE.search(target)
                if m:
                    rfc_num = m.group(1).lower()
                    break
        except Exception:
            pass

    return {
        "rev": rev,
        "state": state,
        "iesg_state": iesg_state,
        "rfceditor_state": rfceditor_state,
        "rfc": rfc_num,
        "title": doc.get("title") or "",
        "intended_std_level": doc.get("intended_std_level") or "",
    }


def format_status(entry: dict | None) -> str:
    if not entry:
        return "Untracked"
    parts = [p for p in [entry.get("state"), entry.get("iesg_state"), entry.get("rfceditor_state")] if p]
    label = " · ".join(parts) if parts else "Unknown"
    if entry.get("rfc"):
        label = f"{entry['rfc'].upper()} ({label})"
    return label


def has_status_moved(old: dict | None, new: dict, include_revs: bool = False) -> bool:
    if old is None:
        return False
    for field in ("state", "iesg_state", "rfceditor_state", "rfc"):
        if (old.get(field) or "") != (new.get(field) or ""):
            return True
    if include_revs and (old.get("rev") or "") != (new.get("rev") or ""):
        return True
    return False


def promote_published_rfcs(standards_doc: dict, published: list[dict], today: str) -> list[str]:
    """Rewrite draft URLs in data/standards.json to verified RFC HTML URLs."""
    promoted_notes: list[str] = []
    if not published:
        return promoted_notes

    rfc_map: dict[str, tuple[str, str]] = {}
    for item in published:
        rfc = item["new"].get("rfc")
        if not rfc:
            continue
        rfc_url = f"https://datatracker.ietf.org/doc/html/{rfc}"
        if verify_http_200(rfc_url):
            rfc_map[item["draft"]] = (rfc.upper().replace("RFC", "RFC "), rfc_url)

    if not rfc_map:
        return promoted_notes

    changed = False
    for std in standards_doc.get("standards", []):
        m = DRAFT_URL_RE.match((std.get("url") or "").strip())
        if m and m.group(1).lower() in rfc_map:
            rfc_label, rfc_url = rfc_map[m.group(1).lower()]
            std["url"] = rfc_url
            changed = True
            promoted_notes.append(f"`{std['id']}` primary `url` -> `{rfc_url}` ({rfc_label})")

        for ref in std.get("references", []):
            if not isinstance(ref, dict):
                continue
            rm = DRAFT_URL_RE.match((ref.get("url") or "").strip())
            if rm and rm.group(1).lower() in rfc_map:
                draft_name = rm.group(1).lower()
                rfc_label, rfc_url = rfc_map[draft_name]
                ref["url"] = rfc_url
                if rfc_label not in (ref.get("label") or ""):
                    ref["label"] = f"{ref.get('label', draft_name)} ({rfc_label})"
                changed = True
                promoted_notes.append(f"`{std['id']}` reference `{draft_name}` -> `{rfc_url}`")

    if changed:
        standards_doc["updated"] = today

    return promoted_notes


def build_markdown(
    today: str,
    total: int,
    moved: list[dict],
    added: list[str],
    errors: list[dict],
    promoted_notes: list[str],
) -> str:
    lines: list[str] = [
        f"## IETF RFC / Draft Status Check ({today})",
        "",
        f"Checked **{total}** tracked IETF Internet-Drafts from `data/standards.json` against the official IETF Datatracker API.",
        "",
    ]
    if moved:
        lines.extend([
            f"### {len(moved)} Draft(s) Moved",
            "",
            "| Draft | Tracked Standard(s) | Previous Status | New Status | Rev | Link |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for m in moved:
            draft = m["draft"]
            stds = ", ".join(f"`{s}`" for s in m["standards"])
            prev_s = format_status(m["old"])
            new_s = format_status(m["new"])
            rev = f"-{m['new']['rev']}" if m["new"].get("rev") else "—"
            rfc = m["new"].get("rfc")
            link = (
                f"[{rfc.upper()}](https://datatracker.ietf.org/doc/html/{rfc})"
                if rfc
                else f"[Datatracker](https://datatracker.ietf.org/doc/{draft}/)"
            )
            lines.append(f"| `{draft}` | {stds} | {prev_s} | **{new_s}** | `{rev}` | {link} |")
        lines.append("")

    if promoted_notes:
        lines.extend(["### Automatic `data/standards.json` RFC Link Promotions", ""])
        for note in promoted_notes:
            lines.append(f"- {note}")
        lines.append("")
        lines.append(
            "> **Maintainer review:** Check whether the affected `standards.json` entries should also advance "
            "`status` (`in-draft` -> `spec-final`/`shipped`), `stage`, or `specRef`."
        )
        lines.append("")

    if added:
        lines.append(f"### Newly Discovered Drafts Added to Snapshot ({len(added)})")
        lines.append("")
        for d in added:
            lines.append(f"- `{d}`")
        lines.append("")

    if errors:
        lines.extend(["### API Fetch Warnings", ""])
        for e in errors:
            lines.append(f"- `{e['draft']}`: {e['error']}")
        lines.append("")

    if not moved and not added and not errors:
        lines.append("No tracked IETF drafts changed status since the last check.")
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check IETF Datatracker status for tracked PQC drafts.")
    parser.add_argument("--update", action="store_true", help="Write updated snapshot (and RFC URL promotions) to disk.")
    parser.add_argument("--init", action="store_true", help="Initialize/refresh data/ietf-rfc-tracker.json without flagging moves.")
    parser.add_argument("--include-revs", action="store_true", help="Treat draft revision bumps as moves even if stage/state is unchanged.")
    parser.add_argument("--json", dest="json_out", help="Write machine-readable JSON summary to path.")
    parser.add_argument("--markdown", dest="md_out", help="Write Markdown PR/summary report to path.")
    args = parser.parse_args()

    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    standards_doc = json.loads(STANDARDS_PATH.read_text(encoding="utf-8"))
    tracked = discover_tracked_drafts(standards_doc)

    previous_snapshot: dict[str, dict] = {}
    if TRACKER_PATH.exists():
        prev_doc = json.loads(TRACKER_PATH.read_text(encoding="utf-8"))
        previous_snapshot = prev_doc.get("drafts", {})

    live: dict[str, dict] = {}
    errors: list[dict] = []

    def _worker(name: str) -> tuple[str, dict | None, str | None]:
        try:
            return name, fetch_draft_status(name), None
        except Exception as exc:
            return name, None, str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for name, data, err_msg in ex.map(_worker, tracked.keys()):
            if err_msg or data is None:
                errors.append({"draft": name, "error": err_msg or "unknown error"})
                if name in previous_snapshot:
                    live[name] = previous_snapshot[name]
            else:
                data["standards"] = tracked[name]
                live[name] = data

    moved: list[dict] = []
    added: list[str] = []
    if not args.init:
        for name in sorted(tracked.keys()):
            if name not in live:
                continue
            old = previous_snapshot.get(name)
            new = live[name]
            if old is None:
                added.append(name)
            elif has_status_moved(old, new, include_revs=args.include_revs):
                moved.append({"draft": name, "standards": tracked[name], "old": old, "new": new})

    published = [m for m in moved if m["new"].get("rfc") and not (m["old"] or {}).get("rfc")]
    promoted_notes: list[str] = []

    if args.init or (args.update and (moved or added)):
        if args.update and published:
            promoted_notes = promote_published_rfcs(standards_doc, published, today)
            if promoted_notes:
                STANDARDS_PATH.write_text(json.dumps(standards_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        snapshot_out = {
            "updated": today,
            "source": "https://datatracker.ietf.org/",
            "drafts": {k: live[k] for k in sorted(live.keys())},
        }
        TRACKER_PATH.write_text(json.dumps(snapshot_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = build_markdown(today, len(tracked), moved, added, errors, promoted_notes)
    summary = {
        "date": today,
        "total": len(tracked),
        "moved": len(moved),
        "published": len(published),
        "added": len(added),
        "errors": len(errors),
        "moved_drafts": [m["draft"] for m in moved],
        "published_rfcs": [m["new"]["rfc"] for m in published if m["new"].get("rfc")],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
