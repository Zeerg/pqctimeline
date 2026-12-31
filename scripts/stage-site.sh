#!/usr/bin/env bash
set -euo pipefail

# Single source of truth for deployed static site assets.
# Any future root files or module directories (e.g., js/ or lib/) must be
# added to this allowlist so CI and GitHub Pages deploy stage identical files.

OUT_DIR="${1:-_site}"

rm -rf "$OUT_DIR" && mkdir -p "$OUT_DIR"
cp -r index.html styles.css app.js js CNAME favicon.svg og-image.png site.webmanifest robots.txt sitemap.xml llms.txt llms-full.txt data tools "$OUT_DIR/"

# Stamp deploy build ID for cache busting (HTML, CSS, JS, JSON) and version.json
RAW_BUILD="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || date +%s)}"
BUILD_ID="$(printf '%s' "$RAW_BUILD" | tr -cd 'a-zA-Z0-9._-' | cut -c1-10)"
if [ -z "$BUILD_ID" ]; then
  BUILD_ID="$(date +%s)"
fi

python3 - "$OUT_DIR" "$BUILD_ID" <<'PY'
import json
import re
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
build_id = sys.argv[2]

(out_dir / "version.json").write_text(
    json.dumps({"build": build_id}, separators=(",", ":")) + "\n",
    encoding="utf-8",
)

index_path = out_dir / "index.html"
html = index_path.read_text(encoding="utf-8")

if "data-build=" not in html:
    html = re.sub(r"<html\b([^>]*)>", rf'<html\1 data-build="{build_id}">', html, count=1)

# Append ?v=<build_id> to local styles.css, js/*.js, and app.js references
html = re.sub(
    r'((?:href|src)="(?:styles\.css|app\.js|js/[a-zA-Z0-9._-]+\.js))"',
    rf'\1?v={build_id}"',
    html,
)

index_path.write_text(html, encoding="utf-8")
PY
