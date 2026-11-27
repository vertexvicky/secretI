from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from secreti.rewriter import restore_from_backup
from secreti.utils import AgentLogger, Finding, run_git


@dataclass
class VerificationCheck:
    name: str
    passed: bool
    detail: str


@dataclass
class VerificationResult:
    passed: bool
    checks: list[VerificationCheck] = field(default_factory=list)
    before_commit_count: int = 0
    after_commit_count: int = 0
    before_secret_count: int = 0
    after_secret_count: int = 0
    restored_from_backup: bool = False


def _collect_all_history_texts(repo_dir: Path) -> list[str]:
    rev_proc = run_git(["rev-list", "--all"], cwd=str(repo_dir))
    commits = [c.strip() for c in rev_proc.stdout.splitlines() if c.strip()]
    seen_blobs: set[str] = set()
    texts: list[str] = []

    for commit in commits:
        tree_proc = run_git(["ls-tree", "-r", commit], cwd=str(repo_dir))
        for entry in tree_proc.stdout.splitlines():
            if "\t" not in entry:
                continue
            meta, _ = entry.split("\t", 1)
            parts = meta.split()
            if len(parts) < 3 or parts[1] != "blob":
                continue
            blob_hash = parts[2]
            if blob_hash in seen_blobs:
                continue
            seen_blobs.add(blob_hash)
            blob_proc = run_git(["cat-file", "-p", blob_hash], cwd=str(repo_dir))
            if "\x00" not in blob_proc.stdout[:8192]:
                texts.append(blob_proc.stdout)
    return texts


def _value_in_texts(value: str, texts: list[str]) -> bool:
    if "\n" in value:
        parts = [p.strip() for p in value.splitlines() if len(p.strip()) >= 16]
        if not parts:
            return any(value in t for t in texts)
        return any(any(part in t for part in parts) for t in texts)
    return any(value in t for t in texts)


def verify_rewrite(
    clone_dir: str | Path,
    backup_dir: str | Path,
    approved_findings: list[Finding],
    unapproved_findings: list[Finding],
    before_commit_count: int,
    logger: AgentLogger | None = None,
) -> VerificationResult:
    clone = Path(clone_dir).resolve()
    checks: list[VerificationCheck] = []

    if logger:
        logger.log("VERIFY", "Running post-rewrite verification assertions")

    history_texts = _collect_all_history_texts(clone)

    leaked_approved = [
        f.masked_value for f in approved_findings if _value_in_texts(f.value, history_texts)
    ]
    checks.append(
        VerificationCheck(
            name="Approved secrets absent from full history",
            passed=len(leaked_approved) == 0,
            detail=(
                f"All {len(approved_findings)} approved secret(s) removed from history."
                if not leaked_approved
                else f"Still found in history: {', '.join(leaked_approved)}"
            ),
        )
    )

    missing_unapproved = [
        f.masked_value for f in unapproved_findings if not _value_in_texts(f.value, history_texts)
    ]
    checks.append(
        VerificationCheck(
            name="Unapproved & KEEP values intact",
            passed=len(missing_unapproved) == 0,
            detail=(
                f"All {len(unapproved_findings)} unapproved/KEEP value(s) preserved unchanged."
                if not missing_unapproved
                else f"Missing or altered: {', '.join(missing_unapproved)}"
            ),
        )
    )

    after_commits = int(
        run_git(["rev-list", "--count", "--all"], cwd=str(clone)).stdout.strip() or "0"
    )
    checks.append(
        VerificationCheck(
            name="Commit count unchanged",
            passed=after_commits == before_commit_count,
            detail=f"Before: {before_commit_count}, After: {after_commits}",
        )
    )

    porcelain = run_git(["status", "--porcelain"], cwd=str(clone)).stdout.strip()
    py_files = list(clone.rglob("*.py"))
    compile_ok = True
    compile_detail = "No Python files to compile"
    if py_files:
        comp = subprocess.run(
            [sys.executable, "-m", "compileall", "-q", str(clone)],
            capture_output=True,
            text=True,
            check=False,
        )
        compile_ok = comp.returncode == 0
        compile_detail = (
            f"compileall passed ({len(py_files)} .py file(s))"
            if compile_ok
            else f"compileall failed: {comp.stderr.strip() or comp.stdout.strip()}"
        )

    tree_clean = porcelain == ""
    checks.append(
        VerificationCheck(
            name="Working tree clean and Python syntax valid",
            passed=tree_clean and compile_ok,
            detail=(
                f"Working tree clean; {compile_detail}."
                if tree_clean and compile_ok
                else f"Working tree clean={tree_clean}; {compile_detail}."
            ),
        )
    )

    all_passed = all(c.passed for c in checks)
    restored = False

    if logger:
        for c in checks:
            level = "INFO" if c.passed else "ERROR"
            status_word = "PASS" if c.passed else "FAIL"
            logger.log("VERIFY", f"[{status_word}] {c.name}: {c.detail}", level=level)

    if not all_passed:
        if logger:
            logger.log(
                "VERIFY",
                "Verification failed; restoring repository from mirror backup",
                level="ERROR",
            )
        restore_from_backup(backup_dir, clone, logger=logger)
        restored = True

    return VerificationResult(
        passed=all_passed,
        checks=checks,
        before_commit_count=before_commit_count,
        after_commit_count=after_commits,
        before_secret_count=len(approved_findings),
        after_secret_count=len(leaked_approved),
        restored_from_backup=restored,
    )
