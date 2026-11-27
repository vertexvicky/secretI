from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from secreti.utils import (
    AgentLogger,
    Finding,
    Location,
    is_file_gitignored,
    is_sensitive_secret_file,
    mask_secret,
    mask_text,
    run_git,
    shannon_entropy,
)

MAX_BLOB_BYTES = 1_000_000

SPECIFIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    (
        "github_token",
        re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    (
        "slack_webhook",
        re.compile(
            r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"
        ),
    ),
    (
        "stripe_key",
        re.compile(r"\b((?:sk_live_|sk_test_|pk_live_|pk_test_|rk_live_|rk_test_|rk_)[0-9A-Za-z]{16,})\b"),
    ),
    (
        "url_with_password",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@'\"`]+:[^/\s@'\"`]+@[^\s'\"`<>]+)"),
    ),
    (
        "jwt_token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ),
    (
        "auth_header_token",
        re.compile(r"(?i)\b(?:Bearer|Basic|Token)\s+([A-Za-z0-9._\-+/=]{16,})"),
    ),
    (
        "url_query_secret",
        re.compile(
            r"(?i)[?&](?:api_key|apikey|key|token|access_token|auth|secret|appid)=([A-Za-z0-9._\-+/=%]{12,})"
        ),
    ),
]

PEM_PATTERN = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----)"
)

AWS_SECRET_PATTERN = re.compile(r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")

GENERIC_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b[A-Za-z0-9_\-]*?(?:password|passwd|secret|token|api_key|apikey|api-key|auth_token|auth-token|access_key|client_secret|private_key|signing_key|key)\b["']?\s*[:=]\s*(?:["']([^"'\n]{4,})["']|(os\.getenv\([^)\n]+\)|os\.environ(?:\.get\([^)\n]+\)|\[[^\]\n]+\])|process\.env\.[A-Za-z0-9_]+|System\.getenv\([^)\n]+\)|\$\{[A-Za-z0-9_]+\}))"""
)

UNQUOTED_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)(?:^|[\s;])(?:export\s+)?[A-Za-z0-9_\-]*?(?:password|passwd|secret|token|api_key|apikey|api-key|auth_token|auth-token|access_key|client_secret|private_key|signing_key|webhook|dsn|key)\b\s*[:=]\s*([^\s"'#;,)}\]]{8,})"""
)

HIGH_ENTROPY_TOKEN_PATTERN = re.compile(
    r"""(?:["']([A-Za-z0-9+/=_\-.]{20,})["']|[:=]\s*([A-Za-z0-9+/=_\-.]{20,})(?=\s|$|[;,]))"""
)
SENSITIVE_KEYWORD_PATTERN = re.compile(
    r"(?i)\b(?:key|secret|token|password|passwd|auth|credential|bearer|apikey|signing|private|webhook)\b"
)
HEX_40_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")

NON_SECRET_LITERAL_WORDS = {
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "string",
    "number",
    "boolean",
    "object",
    "required",
    "optional",
    "default",
}


def _looks_like_unquoted_secret(val: str) -> bool:
    low = val.lower()
    if low in NON_SECRET_LITERAL_WORDS:
        return False
    if any(ch in val for ch in ("(", ")", "[", "]", "{", "}")):
        return False
    if low.startswith(("http://", "https://")) and "@" not in val and "?" not in val:
        return False
    if low.startswith(("self.", "this.", "config.", "settings.", "process.", "os.", "sys.", "req.", "ctx.")):
        return False
    if val.startswith("<") and val.endswith(">"):
        return True
    if any(tok in low for tok in ("your_", "changeme", "replace_me", "example", "dummy", "fake", "sample")):
        return True
    has_digit = any(c.isdigit() for c in val)
    has_token_sym = any(c in "-_+/=." for c in val)
    if len(val) >= 16 and (has_digit or has_token_sym) and shannon_entropy(val) >= 3.0:
        return True
    if has_digit and has_token_sym and shannon_entropy(val) >= 3.2:
        return True
    return False


def _extract_context(lines: list[str], line_idx: int, secret_values: list[str]) -> list[str]:
    start = max(0, line_idx - 5)
    end = min(len(lines), line_idx + 6)
    ctx: list[str] = []
    for i in range(start, end):
        masked_line = mask_text(lines[i], secret_values)
        ctx.append(f"{i + 1}: {masked_line}")
    return ctx


def _scan_blob_text(text: str) -> list[tuple[str, str, int]]:
    matches: list[tuple[str, str, int]] = []
    seen_on_line: dict[int, set[str]] = {}

    def record(key_type: str, value: str, line_num: int) -> None:
        bucket = seen_on_line.setdefault(line_num, set())
        if value in bucket:
            return
        bucket.add(value)
        matches.append((key_type, value, line_num))

    for pem_match in PEM_PATTERN.finditer(text):
        pem_val = pem_match.group(1).strip()
        line_num = text.count("\n", 0, pem_match.start()) + 1
        record("pem_private_key", pem_val, line_num)

    lines = text.splitlines()
    for idx, line in enumerate(lines):
        line_num = idx + 1
        line_specific_values: list[str] = []

        for key_type, pattern in SPECIFIC_PATTERNS:
            for m in pattern.finditer(line):
                val = m.group(1)
                record(key_type, val, line_num)
                line_specific_values.append(val)

        nearby_start = max(0, idx - 2)
        nearby_end = min(len(lines), idx + 3)
        nearby_text = "\n".join(lines[nearby_start:nearby_end]).lower()
        if "aws" in nearby_text:
            for m in AWS_SECRET_PATTERN.finditer(line):
                val = m.group(1)
                if val in line_specific_values or val.startswith("AKIA"):
                    continue
                if HEX_40_PATTERN.match(val):
                    continue
                if shannon_entropy(val) >= 3.5:
                    record("aws_secret_key", val, line_num)
                    line_specific_values.append(val)

        for m in GENERIC_ASSIGNMENT_PATTERN.finditer(line):
            val = m.group(1) or m.group(2)
            if not val:
                continue
            val = val.strip()
            if not val:
                continue
            if any(sv == val or sv in val for sv in line_specific_values):
                continue
            record("generic_secret", val, line_num)
            line_specific_values.append(val)

        for m in UNQUOTED_ASSIGNMENT_PATTERN.finditer(line):
            val = m.group(1).strip()
            if not val or not _looks_like_unquoted_secret(val):
                continue
            if any(sv == val or sv in val or val in sv for sv in line_specific_values):
                continue
            record("generic_secret", val, line_num)
            line_specific_values.append(val)

        if SENSITIVE_KEYWORD_PATTERN.search(nearby_text):
            for m in HIGH_ENTROPY_TOKEN_PATTERN.finditer(line):
                val = m.group(1) or m.group(2)
                if not val or len(val) < 20:
                    continue
                if val.lower().startswith(("http://", "https://")) and "@" not in val:
                    continue
                if any(sv == val or val in sv or sv in val for sv in line_specific_values):
                    continue
                if shannon_entropy(val) > 4.0:
                    record("high_entropy_string", val, line_num)
                    line_specific_values.append(val)

    return matches


def _scan_blob_with_detect_secrets(text: str) -> list[tuple[str, str, int]]:
    try:
        from detect_secrets.core.scan import scan_line
        from detect_secrets.settings import default_settings
    except ImportError:
        return []

    matches: list[tuple[str, str, int]] = []
    seen_on_line: dict[int, set[str]] = {}
    lines = text.splitlines()

    with default_settings():
        for idx, line in enumerate(lines):
            line_num = idx + 1
            for secret in scan_line(line):
                val = (secret.secret_value or "").strip()
                if len(val) < 6:
                    continue
                raw_type = secret.type or "detect_secrets"
                if raw_type in ("Base64 High Entropy String", "Hex High Entropy String"):
                    if len(val) < 16:
                        continue
                    if "=" in val.rstrip("="):
                        continue
                    if re.fullmatch(r"[A-Z][A-Z0-9_]+", val) or re.fullmatch(r"[a-z]+(?:_[a-z]+)+", val):
                        continue
                    if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(val)}(?![A-Za-z0-9_])", line):
                        continue
                if raw_type == "Secret Keyword" and val.lower() in {
                    "true",
                    "false",
                    "none",
                    "null",
                    "undefined",
                    "required",
                    "optional",
                    "default",
                }:
                    continue
                key_type = re.sub(r"[^a-z0-9]+", "_", raw_type.lower()).strip("_") or "detect_secrets"
                bucket = seen_on_line.setdefault(line_num, set())
                if val in bucket:
                    continue
                bucket.add(val)
                matches.append((key_type, val, line_num))

    return matches


def _merge_blob_matches(
    builtin_matches: list[tuple[str, str, int]],
    ds_matches: list[tuple[str, str, int]],
) -> list[tuple[str, str, int, list[str]]]:
    merged: list[tuple[str, str, int, list[str]]] = [
        (key_type, val, line_num, ["builtin"]) for key_type, val, line_num in builtin_matches
    ]

    for ds_type, ds_val, ds_line in ds_matches:
        matched_idx: int | None = None
        for idx, (_, m_val, m_line, _) in enumerate(merged):
            same_line = m_line == ds_line
            multiline_span = "\n" in m_val and m_line <= ds_line <= m_line + m_val.count("\n")
            if (same_line and (ds_val == m_val or ds_val in m_val or m_val in ds_val)) or (
                multiline_span and ds_val in m_val
            ):
                matched_idx = idx
                break
        if matched_idx is not None:
            _, _, _, sources = merged[matched_idx]
            if "detect-secrets" not in sources:
                sources.append("detect-secrets")
        else:
            merged.append((ds_type, ds_val, ds_line, ["detect-secrets"]))

    return merged


def _scan_repo_with_gitleaks(
    repo_path: str,
    logger: AgentLogger | None = None,
) -> list[tuple[str, str, str, int, str]]:
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        if logger:
            logger.log("SCAN", "gitleaks not found on PATH; skipping optional gitleaks scan")
        return []

    fd, report_path_str = tempfile.mkstemp(prefix="secreti_gitleaks_", suffix=".json")
    os.close(fd)
    report_path = Path(report_path_str)
    results: list[tuple[str, str, str, int, str]] = []
    try:
        proc = subprocess.run(
            [
                gitleaks_bin,
                "git",
                repo_path,
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--no-banner",
                "--exit-code",
                "0",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            if logger:
                logger.log("SCAN", f"gitleaks exited with code {proc.returncode}; skipping", level="WARN")
            return []
        if report_path.exists():
            raw = report_path.read_text(encoding="utf-8", errors="replace").strip()
            if raw:
                items = json.loads(raw)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        secret = str(item.get("Secret") or "").strip()
                        if len(secret) < 4:
                            continue
                        rule_id = str(item.get("RuleID") or "gitleaks")
                        file_path = str(item.get("File") or "").replace("\\", "/")
                        start_line = int(item.get("StartLine") or 1)
                        commit = str(item.get("Commit") or "")
                        results.append((rule_id, secret, file_path, start_line, commit))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        if logger:
            logger.log("SCAN", f"gitleaks scan error ({type(exc).__name__}); skipping", level="WARN")
    finally:
        if report_path.exists():
            report_path.unlink()

    return results


def scan_repository(
    repo_path: str | Path,
    logger: AgentLogger | None = None,
) -> list[Finding]:
    repo = str(Path(repo_path).resolve())
    if logger:
        logger.log("SCAN", f"Starting full git history scan on {repo} (builtin + detect-secrets)")

    rev_proc = run_git(["rev-list", "--reverse", "--all"], cwd=repo)
    commits = [c.strip() for c in rev_proc.stdout.splitlines() if c.strip()]
    if logger:
        logger.log("SCAN", f"Found {len(commits)} commits in history")

    blob_cache: dict[str, tuple[list[str], list[tuple[str, str, int, list[str]]]]] = {}
    findings_by_value: dict[str, Finding] = {}
    seen_locations: dict[str, set[tuple[str, int]]] = {}

    for commit in commits:
        tree_proc = run_git(["ls-tree", "-r", commit], cwd=repo)
        for entry in tree_proc.stdout.splitlines():
            if "\t" not in entry:
                continue
            meta, file_path = entry.split("\t", 1)
            parts = meta.split()
            if len(parts) < 3 or parts[1] != "blob":
                continue
            blob_hash = parts[2]

            if blob_hash not in blob_cache:
                size_proc = run_git(["cat-file", "-s", blob_hash], cwd=repo)
                try:
                    blob_size = int(size_proc.stdout.strip())
                except ValueError:
                    blob_size = 0
                if blob_size == 0 or blob_size > MAX_BLOB_BYTES:
                    blob_cache[blob_hash] = ([], [])
                else:
                    blob_proc = run_git(["cat-file", "-p", blob_hash], cwd=repo)
                    raw_text = blob_proc.stdout
                    if "\x00" in raw_text[:8192]:
                        blob_cache[blob_hash] = ([], [])
                    else:
                        blob_lines = raw_text.splitlines()
                        builtin_matches = _scan_blob_text(raw_text)
                        ds_matches = _scan_blob_with_detect_secrets(raw_text)
                        merged_matches = _merge_blob_matches(builtin_matches, ds_matches)
                        blob_cache[blob_hash] = (blob_lines, merged_matches)

            blob_lines, blob_matches = blob_cache[blob_hash]
            if not blob_matches:
                continue

            all_blob_values = [val for _, val, _, _ in blob_matches]
            for key_type, value, line_num, sources in blob_matches:
                if logger:
                    logger.register_secret(value)
                ctx = _extract_context(blob_lines, line_num - 1, all_blob_values)

                if value not in findings_by_value:
                    finding = Finding(
                        value=value,
                        masked_value=mask_secret(value),
                        key_type=key_type,
                        file_path=file_path,
                        line_number=line_num,
                        first_commit=commit,
                        commits=[commit],
                        context=ctx,
                        locations=[
                            Location(
                                file_path=file_path,
                                line_number=line_num,
                                commit_hash=commit,
                                context=ctx,
                            )
                        ],
                        detected_by=list(sources),
                    )
                    findings_by_value[value] = finding
                    seen_locations[value] = {(file_path, line_num)}
                else:
                    finding = findings_by_value[value]
                    for src in sources:
                        if src not in finding.detected_by:
                            finding.detected_by.append(src)
                    if commit not in finding.commits:
                        finding.commits.append(commit)
                    loc_key = (file_path, line_num)
                    if loc_key not in seen_locations[value]:
                        seen_locations[value].add(loc_key)
                        finding.locations.append(
                            Location(
                                file_path=file_path,
                                line_number=line_num,
                                commit_hash=commit,
                                context=ctx,
                            )
                        )

    for rule_id, secret_val, gl_file, gl_line, gl_commit in _scan_repo_with_gitleaks(repo, logger=logger):
        if logger:
            logger.register_secret(secret_val)
        matched_finding: Finding | None = findings_by_value.get(secret_val)
        if matched_finding is None:
            for existing in findings_by_value.values():
                if secret_val in existing.value or existing.value in secret_val:
                    if any(loc.file_path == gl_file and loc.line_number == gl_line for loc in existing.locations):
                        matched_finding = existing
                        break

        if matched_finding is not None:
            if "gitleaks" not in matched_finding.detected_by:
                matched_finding.detected_by.append("gitleaks")
            if gl_commit and gl_commit not in matched_finding.commits:
                matched_finding.commits.append(gl_commit)
        else:
            masked = mask_secret(secret_val)
            ctx = [f"{gl_line}: {masked}"]
            findings_by_value[secret_val] = Finding(
                value=secret_val,
                masked_value=masked,
                key_type=re.sub(r"[^a-z0-9]+", "_", rule_id.lower()).strip("_") or "gitleaks",
                file_path=gl_file or "unknown",
                line_number=gl_line,
                first_commit=gl_commit or (commits[0] if commits else ""),
                commits=[gl_commit] if gl_commit else [],
                context=ctx,
                locations=[
                    Location(
                        file_path=gl_file or "unknown",
                        line_number=gl_line,
                        commit_hash=gl_commit,
                        context=ctx,
                    )
                ],
                detected_by=["gitleaks"],
            )

    findings = list(findings_by_value.values())
    gitignore_cache: dict[str, bool] = {}
    for finding in findings:
        all_paths = [loc.file_path for loc in finding.locations] or [finding.file_path]
        for fp in all_paths:
            if not is_sensitive_secret_file(fp):
                continue
            if fp not in gitignore_cache:
                gitignore_cache[fp] = is_file_gitignored(repo, fp)
            if not gitignore_cache[fp]:
                finding.gitignore_missing = True
                if logger:
                    logger.log(
                        "SCAN",
                        f"Sensitive file '{fp}' containing {finding.masked_value} is NOT in .gitignore",
                        level="WARN",
                    )

    if logger:
        logger.log("SCAN", f"Scan complete: {len(findings)} unique findings discovered")
    return findings
