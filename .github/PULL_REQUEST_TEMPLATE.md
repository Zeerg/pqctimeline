## Summary

<!-- Briefly describe what you added or updated. -->

## Primary References Checklist (Required by CI)

Every config, vendor, standard, algorithm, and advisory must cite live, verifiable primary `https://` sources (`references: [{ "label": "...", "url": "https://..." }]`).

- [ ] All added/edited entries include verified primary `https://` references (official vendor docs, IETF RFC/drafts, NIST FIPS/SP, or government advisories)
- [ ] Ran `python3 scripts/generate-llms.py` to keep `llms.txt`, `llms-full.txt`, and `sitemap.xml` in sync
- [ ] Ran `python3 scripts/validate.py` and `node --check app.js` cleanly with zero errors
