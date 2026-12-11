#!/usr/bin/env python3
"""
CNSA 2.0 template and verify-command accuracy checks for data/configs/*.json.
Imported by scripts/validate.py.
"""

from __future__ import annotations

import re
from typing import Callable

VALID_CNSA2_KEM = ("configured", "mixed", "not-explicit", "not-key-exchange")

TOKEN_1024_RE = re.compile(
    r"(?:SecP384r1MLKEM1024|SecP384r1_MLKEM1024|MLKEM1024|ML-KEM-1024|ML_KEM_1024|"
    r"ke1_mlkem1024|GenerateKey1024|kem1024)",
    re.I,
)
TOKEN_768_RE = re.compile(
    r"(?:X25519MLKEM768|X25519_MLKEM768|SecP256r1MLKEM768|SecP256r1_MLKEM768|"
    r"MLKEM768|ML-KEM-768|ML_KEM_768|mlkem768x25519|ke1_mlkem768|"
    r"GenerateKey768|kem768)",
    re.I,
)
KEM_OR_GROUP_RE = re.compile(
    r"(?:SecP384r1MLKEM1024|SecP384r1_MLKEM1024|MLKEM1024|ML-KEM-1024|ML_KEM_1024|"
    r"ke1_mlkem1024|GenerateKey1024|kem1024|"
    r"X25519MLKEM768|X25519_MLKEM768|SecP256r1MLKEM768|SecP256r1_MLKEM768|"
    r"MLKEM768|ML-KEM-768|ML_KEM_768|mlkem768x25519|sntrup761|ke1_mlkem768|"
    r"GenerateKey768|kem768|"
    r"ML-?KEM|ML_KEM|ssl_ecdh_curve|curvePreferences|KexAlgorithms|ke1_mlkem|"
    r"X25519MLKEM|SecP256r1MLKEM|SecP384r1MLKEM)",
    re.I,
)

# AWS security policies documented to include ML-KEM-1024 (with classical P-384 interop, no 768)
# or offer both ML-KEM-1024 and ML-KEM-768 groups.
DOCUMENTED_1024_POLICIES = (
    "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
)
DOCUMENTED_DUAL_POLICIES = (
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
    "TransferSecurityPolicy-FIPS-2025-03",
)


def strip_template_comments(lines: list[str] | str, lang: str = "") -> str:
    """Strip whole-line and trailing comments from a config template."""
    raw_lines = lines if isinstance(lines, list) else str(lines).splitlines()
    # Ignore block comments in C-family examples, including multiline headers.
    if lang.lower() in ("c", "cpp", "java", "javascript", "go", "rust", "csharp", "swift"):
        raw_lines = re.sub(r"/\*.*?\*/", " ", "\n".join(raw_lines), flags=re.S).splitlines()
    out: list[str] = []
    for line in raw_lines:
        s = str(line).strip()
        if not s or s.startswith(("#", "//", ";", "!")):
            continue
        # Strip trailing // comments without eating https:// or ssh:// URLs
        s = re.sub(r"(?<!:)//.*$", "", s)
        # Strip trailing # comments
        s = re.sub(r"\s+#.*$", "", s)
        # Strip trailing ; comments only in INI/conf/DNS/TOML configs
        if lang in ("ini", "conf", "dns", "zone", "toml"):
            s = re.sub(r"\s+;.*$", "", s)
        if s.strip():
            out.append(s.strip())
    return "\n".join(out)


def validate_cnsa2_meta(meta: dict, err_fn: Callable[[str], None]) -> None:
    """Validate cnsa2KemLabels mapping in data/meta.json."""
    labels = meta.get("cnsa2KemLabels")
    if not isinstance(labels, dict):
        err_fn("data/meta.json: missing required object 'cnsa2KemLabels'")
        return
    for key in VALID_CNSA2_KEM:
        entry = labels.get(key)
        if not isinstance(entry, dict):
            err_fn(f"data/meta.json.cnsa2KemLabels: missing key '{key}'")
            continue
        for field in ("label", "tone", "summary"):
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                err_fn(f"data/meta.json.cnsa2KemLabels.{key}: missing non-empty '{field}'")


def validate_config_cnsa2(
    cfg: dict,
    ctx: str,
    err_fn: Callable[[str], None],
    check_https_url_fn: Callable[..., None],
) -> None:
    """Enforce cnsa2Kem accuracy, comment-stripped template tokens, and verify.cnsa2 rules."""
    kem_status = cfg.get("cnsa2Kem")
    if kem_status not in VALID_CNSA2_KEM:
        err_fn(f"{ctx}: invalid or missing cnsa2Kem {kem_status!r} (expected one of {VALID_CNSA2_KEM})")
        return

    gap = cfg.get("cnsa2Gap")
    if gap is not None:
        if not isinstance(gap, dict):
            err_fn(f"{ctx}.cnsa2Gap: expected object with 'reason' and 'url'")
        else:
            reason = gap.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                err_fn(f"{ctx}.cnsa2Gap: missing non-empty 'reason'")
            check_https_url_fn(gap.get("url"), f"{ctx}.cnsa2Gap", required=True)

    cnsa_tpl = (cfg.get("templates") or {}).get("cnsa2") or []
    stripped = strip_template_comments(cnsa_tpl, cfg.get("lang", ""))
    has_1024 = bool(TOKEN_1024_RE.search(stripped))
    has_768 = bool(TOKEN_768_RE.search(stripped))
    for pol in DOCUMENTED_1024_POLICIES:
        if pol in stripped:
            has_1024 = True
    for pol in DOCUMENTED_DUAL_POLICIES:
        if pol in stripped:
            has_1024 = True
            has_768 = True

    has_kem_or_group = has_1024 or has_768 or bool(KEM_OR_GROUP_RE.search(stripped))

    if kem_status == "configured":
        if not has_1024:
            err_fn(f"{ctx}: cnsa2Kem='configured' requires an ML-KEM-1024 token in non-comment templates.cnsa2")
        if has_768:
            err_fn(f"{ctx}: cnsa2Kem='configured' must not also include ML-KEM-768 in templates.cnsa2")
    elif kem_status == "mixed":
        if not has_1024 or not has_768:
            err_fn(
                f"{ctx}: cnsa2Kem='mixed' requires both ML-KEM-1024 and ML-KEM-768 tokens in templates.cnsa2"
            )
    elif kem_status == "not-explicit":
        if has_1024:
            err_fn(f"{ctx}: cnsa2Kem='not-explicit' must not contain an ML-KEM-1024 token in templates.cnsa2")
    elif kem_status == "not-key-exchange":
        if has_kem_or_group:
            err_fn(
                f"{ctx}: cnsa2Kem='not-key-exchange' must not contain KEM or key-exchange group tokens in templates.cnsa2"
            )

    verify_cnsa2 = (cfg.get("verify") or {}).get("cnsa2")
    if isinstance(verify_cnsa2, str) and verify_cnsa2.strip():
        if TOKEN_768_RE.search(verify_cnsa2):
            err_fn(f"{ctx}.verify.cnsa2: must never test an ML-KEM-768 group")
        if TOKEN_1024_RE.search(verify_cnsa2) and kem_status not in ("configured", "mixed"):
            err_fn(
                f"{ctx}.verify.cnsa2: tests ML-KEM-1024 even though cnsa2Kem={kem_status!r} does not enable it"
            )
