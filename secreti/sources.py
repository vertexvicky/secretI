from __future__ import annotations

import base64
import io
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from secreti.utils import AgentLogger, run_git

IGNORED_COPY_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}


def _init_temp_git_repo(repo_dir: Path, commit_message: str) -> None:
    env = {
        "GIT_AUTHOR_NAME": "secretI",
        "GIT_AUTHOR_EMAIL": "secreti@local",
        "GIT_COMMITTER_NAME": "secretI",
        "GIT_COMMITTER_EMAIL": "secreti@local",
    }
    run_git(["init", "-b", "main"], cwd=str(repo_dir), env=env)
    run_git(["config", "user.name", "secretI"], cwd=str(repo_dir), env=env)
    run_git(["config", "user.email", "secreti@local"], cwd=str(repo_dir), env=env)
    run_git(["add", "-A"], cwd=str(repo_dir), env=env)
    run_git(["commit", "--allow-empty", "-m", commit_message], cwd=str(repo_dir), env=env)


def _ignore_copy_patterns(_dir: str, names: list[str]) -> set[str]:
    return {name for name in names if name in IGNORED_COPY_DIRS}


def prepare_local_repo(
    repo_path: str | Path,
    logger: AgentLogger | None = None,
) -> Path:
    raw = str(repo_path).strip().strip('"').strip("'")
    if not raw:
        raise ValueError("Repository path is empty. Enter a valid local folder path or generate the demo fixture.")
    candidate = Path(raw)
    if not candidate.exists() or not candidate.is_dir():
        raise ValueError(
            f"Repository directory not found: {raw}. Generate the demo fixture or enter an existing folder path."
        )

    resolved = candidate.resolve()
    probe = run_git(["rev-parse", "--is-inside-work-tree"], cwd=str(resolved), check=False)
    if probe.returncode == 0 and probe.stdout.strip().lower() == "true":
        if logger:
            logger.log("SOURCE", f"Using local git repository at {resolved}")
        return resolved

    temp_root = Path(tempfile.mkdtemp(prefix="secreti_local_"))
    dest = temp_root / resolved.name
    shutil.copytree(resolved, dest, ignore=_ignore_copy_patterns)
    _init_temp_git_repo(dest, "Imported local directory for secretI scan")
    if logger:
        logger.log(
            "SOURCE",
            f"Local folder {resolved} is not a git repository; initialized temporary git snapshot at {dest}",
        )
    return dest


def prepare_zip_repo(
    zip_bytes: bytes,
    filename: str = "project.zip",
    logger: AgentLogger | None = None,
) -> Path:
    if not zip_bytes:
        raise ValueError("Uploaded ZIP file is empty.")

    extract_root = Path(tempfile.mkdtemp(prefix="secreti_zip_")).resolve()
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for member in zf.infolist():
                member_path = (extract_root / member.filename).resolve()
                try:
                    member_path.relative_to(extract_root)
                except ValueError as exc:
                    raise ValueError(f"Unsafe path detected in ZIP archive: {member.filename}") from exc
            zf.extractall(extract_root)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid ZIP archive: {filename}") from exc

    entries = [p for p in extract_root.iterdir() if p.name != "__MACOSX"]
    target = entries[0] if len(entries) == 1 and entries[0].is_dir() else extract_root

    if (target / ".git").exists():
        probe = run_git(["rev-parse", "--is-inside-work-tree"], cwd=str(target), check=False)
        if probe.returncode == 0 and probe.stdout.strip().lower() == "true":
            if logger:
                logger.log("SOURCE", f"Extracted git repository from ZIP '{filename}' to {target}")
            return target

    _init_temp_git_repo(target, f"Imported from ZIP archive ({filename})")
    if logger:
        logger.log("SOURCE", f"Extracted project ZIP '{filename}' and initialized git snapshot at {target}")
    return target


def prepare_github_repo(
    repo_url: str,
    token: str | None = None,
    logger: AgentLogger | None = None,
) -> Path:
    clean_url = repo_url.strip()
    if not clean_url or not clean_url.startswith(("https://", "http://", "git@")):
        raise ValueError(
            "Invalid repository URL. Provide an https://, http://, or git@ GitHub repository URL."
        )

    clean_token = (token or "").strip()
    if logger and clean_token:
        logger.register_secret(clean_token)

    dest_root = Path(tempfile.mkdtemp(prefix="secreti_gh_")).resolve()
    dest = dest_root / "repo"

    clone_args: list[str] = []
    if clean_token and clean_url.startswith(("https://", "http://")):
        b64_token = base64.b64encode(f"x-access-token:{clean_token}".encode("utf-8")).decode("ascii")
        clone_args.extend(["-c", f"http.extraheader=Authorization: Basic {b64_token}"])
    clone_args.extend(["clone", clean_url, str(dest)])

    if logger:
        logger.log("SOURCE", f"Cloning GitHub repository {clean_url} into {dest}")

    try:
        run_git(clone_args, cwd=str(dest_root))
    except RuntimeError as exc:
        err_msg = str(exc)
        if clean_token:
            err_msg = err_msg.replace(clean_token, "***")
        if logger:
            err_msg = logger.redact(err_msg)
        raise RuntimeError(f"Failed to clone repository: {err_msg}") from exc

    if logger:
        logger.log("SOURCE", f"Cloned repository successfully to {dest}")
    return dest


def create_clean_zip_bytes(
    repo_dir: str | Path,
    include_git: bool = False,
) -> bytes:
    root = Path(repo_dir).resolve()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(root):
            if not include_git and ".git" in dirnames:
                dirnames.remove(".git")
            for name in filenames:
                full_path = Path(dirpath) / name
                rel_path = full_path.relative_to(root).as_posix()
                zf.write(full_path, arcname=rel_path)
    buf.seek(0)
    return buf.getvalue()
