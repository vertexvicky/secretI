from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from secreti.utils import (
    AgentLogger,
    Finding,
    is_file_gitignored,
    is_sensitive_secret_file,
    run_git,
)


def _handle_remove_readonly(func: Callable[..., Any], path: str, exc: BaseException) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _rmtree_force(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onexc=_handle_remove_readonly)


@dataclass
class RewriteResult:
    source_repo: Path
    backup_dir: Path
    clone_dir: Path
    before_commit_count: int
    approved_count: int
    env_hardened: bool
    hardened_files: list[str] = field(default_factory=list)


@dataclass
class PushResult:
    attempted: bool
    success: bool
    target: str
    branch: str
    used_fallback: bool
    message: str


def _ensure_filter_repo(logger: AgentLogger | None = None) -> list[str]:
    scripts_dir = Path(sys.executable).resolve().parent
    for candidate in ("git-filter-repo.exe", "git-filter-repo"):
        exe = scripts_dir / candidate
        if exe.exists():
            return [sys.executable, str(exe)] if candidate == "git-filter-repo" else [str(exe)]

    which_exe = shutil.which("git-filter-repo")
    if which_exe:
        return [which_exe]

    probe = subprocess.run(
        [sys.executable, "-c", "import git_filter_repo"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0:
        return [sys.executable, "-c", "import git_filter_repo; git_filter_repo.main()"]

    if logger:
        logger.log(
            "REWRITE",
            "git-filter-repo not found; attempting pip install git-filter-repo",
            level="WARN",
        )
    install = subprocess.run(
        [sys.executable, "-m", "pip", "install", "git-filter-repo"],
        capture_output=True,
        text=True,
        check=False,
    )
    if install.returncode != 0:
        raise RuntimeError(
            "git-filter-repo is missing and automatic installation failed. "
            "Install it manually with: pip install git-filter-repo"
        )

    return [sys.executable, "-c", "import git_filter_repo; git_filter_repo.main()"]


def _count_commits(repo_dir: Path) -> int:
    proc = run_git(["rev-list", "--count", "--all"], cwd=str(repo_dir))
    return int(proc.stdout.strip() or "0")


def _get_origin_url(repo_dir: Path) -> str | None:
    proc = run_git(["remote", "get-url", "origin"], cwd=str(repo_dir), check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return None


def _get_current_branch(repo_dir: Path) -> str:
    proc = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo_dir), check=False)
    branch = proc.stdout.strip()
    if not branch or branch == "HEAD":
        return "main"
    return branch


def _harden_sensitive_files(
    clone_dir: Path,
    approved_findings: list[Finding],
    logger: AgentLogger | None = None,
) -> list[str]:
    sensitive_paths: list[str] = []
    seen_paths: set[str] = set()
    for finding in approved_findings:
        candidates = [loc.file_path for loc in (finding.locations or [])] or [finding.file_path]
        for raw_fp in candidates:
            fp = raw_fp.replace("\\", "/")
            if is_sensitive_secret_file(fp) and fp not in seen_paths:
                seen_paths.add(fp)
                sensitive_paths.append(fp)

    if not sensitive_paths:
        return []

    gitignore_path = clone_dir / ".gitignore"
    existing = (
        gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if gitignore_path.exists()
        else []
    )
    existing_stripped = {line.strip() for line in existing}
    hardened: list[str] = []
    files_to_stage: list[str] = []

    for fp in sensitive_paths:
        if fp not in existing_stripped and not is_file_gitignored(clone_dir, fp):
            existing.append(fp)
            existing_stripped.add(fp)
            hardened.append(fp)

        file_on_disk = clone_dir / fp
        file_name = Path(fp).name.lower()
        if (file_name == ".env" or file_name.startswith(".env.")) and file_on_disk.exists():
            var_names: list[str] = []
            for raw_line in file_on_disk.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key = line.split("=", 1)[0].strip()
                if key:
                    var_names.append(key)
            example_rel = f"{fp}.example"
            example_path = clone_dir / example_rel
            example_content = "\n".join(f"{name}=" for name in var_names) + ("\n" if var_names else "")
            example_path.write_text(example_content, encoding="utf-8", newline="\n")
            files_to_stage.append(example_rel)

    if hardened:
        gitignore_path.write_text("\n".join(existing) + "\n", encoding="utf-8", newline="\n")
        files_to_stage.append(".gitignore")

    if files_to_stage:
        run_git(["add", *files_to_stage], cwd=str(clone_dir))
        status = run_git(["status", "--porcelain"], cwd=str(clone_dir)).stdout.strip()
        if status:
            run_git(
                [
                    "-c",
                    "user.name=secretI",
                    "-c",
                    "user.email=secreti@local",
                    "commit",
                    "--amend",
                    "--no-edit",
                ],
                cwd=str(clone_dir),
            )
    if logger and hardened:
        logger.log(
            "REWRITE",
            f"Added sensitive file(s) to .gitignore: {', '.join(hardened)}",
        )
    return hardened


def _build_replace_lines(approved_findings: list[Finding]) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()
    for finding in approved_findings:
        val = finding.value
        if "\n" in val:
            for part in val.splitlines():
                part_clean = part.strip("\r")
                if part_clean and part_clean not in seen:
                    seen.add(part_clean)
                    lines.append(f"literal:{part_clean}==>***REMOVED***")
        else:
            if val and val not in seen:
                seen.add(val)
                if val.startswith(("os.getenv(", "os.environ", "process.env.", "System.getenv(")):
                    lines.append(f'literal:{val}==>"***REMOVED***"')
                else:
                    lines.append(f"literal:{val}==>***REMOVED***")
    return lines


def rewrite_history(
    source_repo: str | Path,
    approved_findings: list[Finding],
    backup_root: str | Path = "./secreti_backup",
    work_root: str | Path | None = None,
    logger: AgentLogger | None = None,
) -> RewriteResult:
    src = Path(source_repo).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Repository path does not exist: {src}")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    backup_base = Path(backup_root).resolve()
    backup_base.mkdir(parents=True, exist_ok=True)
    backup_dir = backup_base / timestamp

    if work_root is not None:
        clone_base = Path(work_root).resolve()
        clone_base.mkdir(parents=True, exist_ok=True)
        clone_dir = clone_base / f"clone_{timestamp}"
    else:
        clone_dir = Path(tempfile.mkdtemp(prefix="secreti_clone_"))

    if logger:
        logger.log("REWRITE", f"Creating mirror backup at {backup_dir}")
    run_git(["clone", "--mirror", str(src), str(backup_dir)], cwd=str(src.parent))

    if logger:
        logger.log("REWRITE", f"Creating fresh working clone at {clone_dir}")
    if clone_dir.exists():
        _rmtree_force(clone_dir)
    run_git(["clone", "--no-hardlinks", str(src), str(clone_dir)], cwd=str(src.parent))

    origin_url = _get_origin_url(src)
    if origin_url:
        run_git(["remote", "set-url", "origin", origin_url], cwd=str(clone_dir))

    before_commits = _count_commits(clone_dir)

    if not approved_findings:
        if logger:
            logger.log("REWRITE", "No approved findings to remove; skipping git-filter-repo")
        return RewriteResult(
            source_repo=src,
            backup_dir=backup_dir,
            clone_dir=clone_dir,
            before_commit_count=before_commits,
            approved_count=0,
            env_hardened=False,
        )

    filter_cmd = _ensure_filter_repo(logger=logger)
    replace_lines = _build_replace_lines(approved_findings)

    fd, replace_path_str = tempfile.mkstemp(prefix="secreti_replace_", suffix=".txt")
    replace_path = Path(replace_path_str)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(replace_lines) + "\n")

        if logger:
            logger.log(
                "REWRITE",
                f"Running git-filter-repo on fresh clone for {len(approved_findings)} approved finding(s)",
            )
        proc = subprocess.run(
            [*filter_cmd, "--replace-text", str(replace_path), "--force"],
            cwd=str(clone_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            err_msg = proc.stderr.strip() or proc.stdout.strip()
            if logger:
                err_msg = logger.redact(err_msg)
            raise RuntimeError(f"git-filter-repo failed: {err_msg}")
    finally:
        if replace_path.exists():
            replace_path.unlink()
        if logger:
            logger.log("REWRITE", "Deleted temporary replace-text file")

    if origin_url:
        existing_origin = _get_origin_url(clone_dir)
        if not existing_origin:
            run_git(["remote", "add", "origin", origin_url], cwd=str(clone_dir))

    hardened_files = _harden_sensitive_files(clone_dir, approved_findings, logger=logger)
    env_hardened = len(hardened_files) > 0

    return RewriteResult(
        source_repo=src,
        backup_dir=backup_dir,
        clone_dir=clone_dir,
        before_commit_count=before_commits,
        approved_count=len(approved_findings),
        env_hardened=env_hardened,
        hardened_files=hardened_files,
    )


def restore_from_backup(
    backup_dir: str | Path,
    target_clone_dir: str | Path,
    logger: AgentLogger | None = None,
) -> Path:
    backup = Path(backup_dir).resolve()
    target = Path(target_clone_dir).resolve()
    if target.exists():
        _rmtree_force(target)
    run_git(["clone", str(backup), str(target)], cwd=str(backup.parent))
    if logger:
        logger.log("RECOVERY", f"Restored repository from backup {backup} to {target}", level="WARN")
    return target


def push_rewritten_repo(
    clone_dir: str | Path,
    push_target: str | None = None,
    allow_force_push: bool = False,
    logger: AgentLogger | None = None,
) -> PushResult:
    clone = Path(clone_dir).resolve()
    target = push_target or _get_origin_url(clone)
    if not target:
        msg = "No push target or origin remote configured; skipping push."
        if logger:
            logger.log("PUSH", msg, level="WARN")
        return PushResult(
            attempted=False,
            success=False,
            target="",
            branch="",
            used_fallback=False,
            message=msg,
        )

    branch = _get_current_branch(clone)
    push_args = ["push"]
    if allow_force_push:
        push_args.append("--force")
    push_args.extend([target, f"HEAD:refs/heads/{branch}"])

    if logger:
        mode = "force-push" if allow_force_push else "push"
        logger.log("PUSH", f"Attempting {mode} of branch '{branch}' to {target}")

    proc = run_git(push_args, cwd=str(clone), check=False)
    if proc.returncode == 0:
        msg = f"Pushed rewritten history to {target} ({branch})."
        if logger:
            logger.log("PUSH", msg)
        return PushResult(
            attempted=True,
            success=True,
            target=target,
            branch=branch,
            used_fallback=False,
            message=msg,
        )

    reject_reason = proc.stderr.strip() or proc.stdout.strip()
    if logger:
        logger.log(
            "PUSH",
            f"Push to '{branch}' was rejected ({reject_reason}). "
            "Falling back to branch 'secreti-clean'.",
            level="WARN",
        )

    fallback_branch = "secreti-clean"
    fb_proc = run_git(
        ["push", "--force", target, f"HEAD:refs/heads/{fallback_branch}"],
        cwd=str(clone),
        check=False,
    )
    if fb_proc.returncode == 0:
        msg = (
            f"Direct push to '{branch}' was rejected (protected branch or non-fast-forward). "
            f"Pushed rewritten history to fallback branch '{fallback_branch}' instead."
        )
        if logger:
            logger.log("PUSH", msg)
        return PushResult(
            attempted=True,
            success=True,
            target=target,
            branch=fallback_branch,
            used_fallback=True,
            message=msg,
        )

    fb_err = fb_proc.stderr.strip() or fb_proc.stdout.strip()
    msg = f"Both primary push and fallback branch '{fallback_branch}' push failed: {fb_err}"
    if logger:
        logger.log("PUSH", msg, level="ERROR")
    return PushResult(
        attempted=True,
        success=False,
        target=target,
        branch=fallback_branch,
        used_fallback=True,
        message=msg,
    )
