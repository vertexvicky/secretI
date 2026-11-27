from __future__ import annotations

import re
from pathlib import PurePosixPath

from secreti.utils import AgentLogger, Finding

PLACEHOLDER_SUBSTRINGS = (
    "your_",
    "xxxx",
    "changeme",
    "example",
    "dummy",
    "fake",
    "sample",
    "todo",
    "replace_me",
)

ANGLE_PLACEHOLDER_RE = re.compile(r"<[^>\s]{2,}>")
ENV_REF_PATTERNS = (
    re.compile(r"\bos\.getenv\b"),
    re.compile(r"\bos\.environ\b"),
    re.compile(r"\bprocess\.env\b"),
    re.compile(r"\bSystem\.getenv\b"),
    re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}"),
)

GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA512_RE = re.compile(r"^[0-9a-fA-F]{128}$")
INTEGRITY_HASH_RE = re.compile(r"^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{20,}$")

LOCKFILE_NAMES = {"package-lock.json", "yarn.lock", "poetry.lock"}


def _is_example_or_doc_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/")
    p = PurePosixPath(norm)
    name_lower = p.name.lower()
    if name_lower.startswith("readme"):
        return True
    if name_lower.endswith(".example") or name_lower.endswith(".sample"):
        return True
    if name_lower == ".env.example":
        return True
    if any(part.lower() in {"docs", "doc"} for part in p.parts[:-1]):
        return True
    return False


def _is_lockfile_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/")
    name_lower = PurePosixPath(norm).name.lower()
    return name_lower in LOCKFILE_NAMES


def check_prefilter(finding: Finding) -> tuple[bool, str]:
    val = finding.value.strip()
    val_lower = val.lower()

    if len(val) >= 4 and len(set(val)) == 1:
        return True, "Placeholder value (single repeated character)"

    for token in PLACEHOLDER_SUBSTRINGS:
        if token in val_lower:
            return True, f"Placeholder value containing '{token}'"

    if ANGLE_PLACEHOLDER_RE.search(val):
        return True, "Placeholder value with angle-bracket template"

    for pat in ENV_REF_PATTERNS:
        if pat.search(val):
            return True, "Environment variable reference"

    if GIT_SHA_RE.match(val):
        return True, "Git commit SHA-1 hash"
    if UUID_RE.match(val):
        return True, "UUID identifier"
    if SHA256_RE.match(val) or SHA512_RE.match(val):
        return True, "SHA-256/SHA-512 cryptographic hash"
    if INTEGRITY_HASH_RE.match(val):
        return True, "Subresource integrity hash"

    context_joined = "\n".join(finding.context).lower()
    if val_lower.startswith("data:image/") or ";base64," in val_lower or "data:image/" in context_joined:
        return True, "Base64 image or data URI"

    all_paths = [loc.file_path for loc in finding.locations] or [finding.file_path]
    if all(_is_lockfile_path(fp) for fp in all_paths):
        return True, "Appears only in a dependency lockfile"

    if all(_is_example_or_doc_path(fp) for fp in all_paths):
        return True, "Located only in documentation or example file"

    return False, ""


def apply_prefilter(
    findings: list[Finding],
    logger: AgentLogger | None = None,
) -> tuple[list[Finding], list[Finding]]:
    kept: list[Finding] = []
    remaining: list[Finding] = []

    for finding in findings:
        should_keep, reason = check_prefilter(finding)
        if should_keep:
            finding.verdict = "KEEP"
            finding.confidence = 1.0
            finding.reason = f"Pre-filter: {reason}"
            finding.prefilter_kept = True
            finding.prefilter_reason = reason
            kept.append(finding)
            if logger:
                logger.log(
                    "PREFILTER",
                    f"KEEP {finding.masked_value} ({finding.file_path}): {reason}",
                )
        else:
            remaining.append(finding)

    if logger:
        logger.log(
            "PREFILTER",
            f"Pre-filter kept {len(kept)} findings; {len(remaining)} remaining for LLM review",
        )
    return kept, remaining
