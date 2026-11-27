from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from secreti.liveness import run_liveness_checks
from secreti.prefilter import apply_prefilter
from secreti.reviewer import review_findings
from secreti.rewriter import PushResult, RewriteResult, push_rewritten_repo, rewrite_history
from secreti.scanner import scan_repository
from secreti.utils import AgentLogger, Finding, LogEntry, load_dotenv
from secreti.verifier import VerificationResult, verify_rewrite


@dataclass
class ScanResult:
    repo_path: Path
    findings: list[Finding]
    prefilter_kept_count: int
    llm_reviewed_count: int
    remove_count: int
    keep_count: int
    needs_human_count: int


@dataclass
class RewriteReport:
    rewrite: RewriteResult
    verification: VerificationResult
    push: PushResult | None
    removed_count: int
    total_findings: int
    kept_count: int
    needs_human_count: int
    summary_line: str
    revoke_reminders: list[str] = field(default_factory=list)


class SecretIAgent:
    def __init__(self, on_log: Callable[[LogEntry], None] | None = None) -> None:
        self.logger = AgentLogger(on_log=on_log)

    def scan_and_review(
        self,
        repo_path: str | Path,
        run_liveness: bool = False,
    ) -> ScanResult:
        load_dotenv()
        repo = Path(repo_path).resolve()
        all_findings = scan_repository(repo, logger=self.logger)
        kept_prefilter, to_review = apply_prefilter(all_findings, logger=self.logger)

        if to_review:
            review_findings(to_review, logger=self.logger)

        if run_liveness:
            run_liveness_checks(all_findings, logger=self.logger)

        for finding in all_findings:
            finding.approved = finding.verdict == "REMOVE"

        remove_count = sum(1 for f in all_findings if f.verdict == "REMOVE")
        keep_count = sum(1 for f in all_findings if f.verdict == "KEEP")
        needs_human_count = sum(1 for f in all_findings if f.verdict == "NEEDS_HUMAN")

        self.logger.log(
            "GATE",
            f"Ready for human approval: {remove_count} to remove, {keep_count} kept, "
            f"{needs_human_count} need your review",
        )

        return ScanResult(
            repo_path=repo,
            findings=all_findings,
            prefilter_kept_count=len(kept_prefilter),
            llm_reviewed_count=len(to_review),
            remove_count=remove_count,
            keep_count=keep_count,
            needs_human_count=needs_human_count,
        )

    def approve_and_rewrite(
        self,
        scan_result: ScanResult,
        approved_indices: list[int] | None = None,
        backup_root: str | Path = "./secreti_backup",
        work_root: str | Path | None = None,
        push_target: str | None = None,
        allow_force_push: bool = False,
        do_push: bool = False,
    ) -> RewriteReport:
        findings = scan_result.findings
        if approved_indices is not None:
            approved_set = set(approved_indices)
            for idx, f in enumerate(findings):
                f.approved = idx in approved_set

        approved = [f for f in findings if f.approved]
        unapproved = [f for f in findings if not f.approved]

        rewrite_res = rewrite_history(
            source_repo=scan_result.repo_path,
            approved_findings=approved,
            backup_root=backup_root,
            work_root=work_root,
            logger=self.logger,
        )

        verify_res = verify_rewrite(
            clone_dir=rewrite_res.clone_dir,
            backup_dir=rewrite_res.backup_dir,
            approved_findings=approved,
            unapproved_findings=unapproved,
            before_commit_count=rewrite_res.before_commit_count,
            logger=self.logger,
        )

        push_res: PushResult | None = None
        if do_push and verify_res.passed:
            push_res = push_rewritten_repo(
                clone_dir=rewrite_res.clone_dir,
                push_target=push_target,
                allow_force_push=allow_force_push,
                logger=self.logger,
            )

        removed_count = len(approved) if verify_res.passed else 0
        total_findings = len(findings)
        needs_human_count = sum(1 for f in unapproved if f.verdict == "NEEDS_HUMAN")
        kept_count = len(unapproved) - needs_human_count

        summary_line = (
            f"Removed {removed_count} of {total_findings} findings. "
            f"Kept {kept_count}. Needs your review: {needs_human_count}."
        )
        self.logger.log("DONE", summary_line)

        revoke_reminders = [
            f"REVOKE NOW: {f.masked_value} ({f.key_type}) from {f.file_path} — "
            "rewriting git history does not undo prior exposure."
            for f in approved
        ]

        return RewriteReport(
            rewrite=rewrite_res,
            verification=verify_res,
            push=push_res,
            removed_count=removed_count,
            total_findings=total_findings,
            kept_count=kept_count,
            needs_human_count=needs_human_count,
            summary_line=summary_line,
            revoke_reminders=revoke_reminders,
        )
