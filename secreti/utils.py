from __future__ import annotations

import math
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable


def load_dotenv(
    dotenv_path: str | Path | None = None,
    override: bool = False,
) -> dict[str, str]:
    candidates = (
        [Path(dotenv_path)]
        if dotenv_path is not None
        else [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    )
    loaded: dict[str, str] = {}
    target = next((p for p in candidates if p.is_file()), None)
    if target is None:
        return loaded

    for raw_line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if override or key not in os.environ or not os.environ[key].strip():
            os.environ[key] = val
            loaded[key] = val
    return loaded


def mask_secret(value: str) -> str:
    if not value:
        return "***"
    cleaned = value.strip().replace("\r", "").replace("\n", " ")
    if len(cleaned) <= 6:
        if len(cleaned) <= 2:
            return "***"
        return f"{cleaned[0]}...{cleaned[-1]}"
    return f"{cleaned[:4]}...{cleaned[-2:]}"


def mask_text(text: str, secrets: Iterable[str]) -> str:
    if not text:
        return text
    result = text
    unique_secrets = sorted(
        {s for s in secrets if s},
        key=len,
        reverse=True,
    )
    for secret in unique_secrets:
        if secret in result:
            result = result.replace(secret, mask_secret(secret))
        if "\n" in secret:
            for line in secret.splitlines():
                stripped = line.strip()
                if len(stripped) >= 12 and stripped in result:
                    result = result.replace(stripped, mask_secret(stripped))
    return result


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


@dataclass
class Location:
    file_path: str
    line_number: int
    commit_hash: str
    context: list[str] = field(default_factory=list)


@dataclass
class Finding:
    value: str
    masked_value: str
    key_type: str
    file_path: str
    line_number: int
    first_commit: str
    commits: list[str] = field(default_factory=list)
    context: list[str] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)
    verdict: str = "NEEDS_HUMAN"
    confidence: float = 0.0
    reason: str = ""
    evidence: list[str] = field(default_factory=list)
    is_public_by_design: bool = False
    prefilter_kept: bool = False
    prefilter_reason: str = ""
    liveness: str = "NOT_CHECKED"
    approved: bool = False
    detected_by: list[str] = field(default_factory=list)
    gitignore_missing: bool = False

    def __repr__(self) -> str:
        return (
            f"Finding(masked_value={self.masked_value!r}, key_type={self.key_type!r}, "
            f"file_path={self.file_path!r}, verdict={self.verdict!r}, "
            f"confidence={self.confidence!r}, locations={len(self.locations)})"
        )


@dataclass
class LogEntry:
    timestamp: str
    step: str
    message: str
    level: str = "INFO"


class AgentLogger:
    def __init__(self, on_log: Callable[[LogEntry], None] | None = None) -> None:
        self.entries: list[LogEntry] = []
        self._secrets: set[str] = set()
        self._on_log = on_log

    def set_listener(self, on_log: Callable[[LogEntry], None] | None) -> None:
        self._on_log = on_log

    def register_secret(self, secret: str) -> None:
        if secret and len(secret) >= 4:
            self._secrets.add(secret)
            if "\n" in secret:
                for line in secret.splitlines():
                    s = line.strip()
                    if len(s) >= 12:
                        self._secrets.add(s)

    def register_secrets(self, secrets: Iterable[str]) -> None:
        for secret in secrets:
            self.register_secret(secret)

    def redact(self, text: str) -> str:
        return mask_text(text, self._secrets)

    def log(self, step: str, message: str, level: str = "INFO") -> LogEntry:
        safe_message = self.redact(str(message))
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        entry = LogEntry(timestamp=ts, step=step, message=safe_message, level=level)
        self.entries.append(entry)
        if self._on_log is not None:
            self._on_log(entry)
        return entry

    def format_lines(self) -> list[str]:
        return [
            f"[{e.timestamp}] [{e.step}] [{e.level}] {e.message}"
            for e in self.entries
        ]


def run_git(
    args: list[str],
    cwd: str,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=merged_env,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return proc


def is_sensitive_secret_file(file_path: str) -> bool:
    norm = file_path.replace("\\", "/")
    p = PurePosixPath(norm)
    name = p.name.lower()
    if name.endswith((".example", ".sample", ".template")):
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    if name == ".secrets" or name.startswith(".secrets."):
        return True
    if name in {
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.toml",
        "credentials.json",
    }:
        return True
    if name.startswith("service-account") and name.endswith(".json"):
        return True
    if p.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}:
        return True
    return False


def is_file_gitignored(repo_dir: str | Path, file_path: str) -> bool:
    proc = run_git(["check-ignore", "-q", file_path], cwd=str(repo_dir), check=False)
    return proc.returncode == 0
