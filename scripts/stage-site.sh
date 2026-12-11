#!/usr/bin/env bash
set -euo pipefail

# Single source of truth for deployed static site assets.
# Any future root files or module directories (e.g., js/ or lib/) must be
# added to this allowlist so CI and GitHub Pages deploy stage identical files.

OUT_DIR="${1:-_site}"

rm -rf "$OUT_DIR" && mkdir -p "$OUT_DIR"
cp -r index.html styles.css app.js js CNAME favicon.svg og-image.png site.webmanifest robots.txt sitemap.xml llms.txt llms-full.txt data tools "$OUT_DIR/"
