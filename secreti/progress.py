from __future__ import annotations

import re

SCAN_STAGES = (
    "Preparing workspace",
    "Scanning repository history",
    "Applying policy rules",
    "Reviewing findings",
    "Preparing results",
)
SCAN_BASES = (5, 15, 45, 55, 100)
SCAN_STEP_MAP = {
    "SOURCE": 0,
    "SCAN": 1,
    "PREFILTER": 2,
    "REVIEW": 3,
    "LIVENESS": 3,
    "GATE": 4,
}

REMEDIATION_STAGES = (
    "Creating secure backup",
    "Applying approved remediations",
    "Running verification checks",
    "Finalizing report",
)
REMEDIATION_BASES = (10, 35, 70, 95)

REVIEW_START = 55
REVIEW_END = 95

HIDDEN_FRAGMENTS = (
    "skipping optional gitleaks scan",
    "Deleted temporary replace-text file",
)

REPLACEMENTS = (
    (" (builtin + detect-secrets)", ""),
    ("with Gemini", "with analysis engine"),
    ("Gemini", "Analysis service"),
    ("git-filter-repo", "history remediation engine"),
    ("detect-secrets", "analysis engine"),
    ("gitleaks", "analysis engine"),
    ("Pre-filter", "Policy rule"),
    ("pre-filter", "policy rule"),
    ("LLM review", "automated review"),
    ("mirror backup", "secure backup"),
)


def format_corporate_entry(timestamp: str, step: str, message: str) -> str | None:
    for fragment in HIDDEN_FRAGMENTS:
        if fragment in message:
            return None
    cleaned = message
    for old, new in REPLACEMENTS:
        cleaned = cleaned.replace(old, new)
    label = "POLICY" if step == "PREFILTER" else step
    return f"[{timestamp}] [{label}] {cleaned}"


class ProgressTracker:
    def __init__(self, mode: str = "scan") -> None:
        if mode not in ("scan", "remediation"):
            raise ValueError("mode must be 'scan' or 'remediation'")
        self.mode = mode
        self.stages = SCAN_STAGES if mode == "scan" else REMEDIATION_STAGES
        self.bases = SCAN_BASES if mode == "scan" else REMEDIATION_BASES
        self.stage = 0
        self.percent = float(self.bases[0]) if mode == "scan" else 0.0
        self.review_total = 0
        self.review_done = 0
        self.complete = False

    def _move(self, stage_index: int) -> None:
        self.stage = max(self.stage, stage_index)
        self.percent = max(self.percent, float(self.bases[stage_index]))

    def advance(self, step: str, message: str) -> None:
        if self.mode == "scan":
            index = SCAN_STEP_MAP.get(step)
            if index is None:
                return
            self._move(index)
            if step == "REVIEW":
                match = re.search(r"Reviewing (\d+) findings", message)
                if match:
                    self.review_total = int(match.group(1))
                    self.percent = max(self.percent, float(REVIEW_START))
                elif self.review_total and not message.startswith("Reviewing"):
                    self.review_done += 1
                    span = REVIEW_END - REVIEW_START
                    ratio = min(self.review_done / self.review_total, 1.0)
                    self.percent = max(self.percent, REVIEW_START + span * ratio)
        else:
            if step == "REWRITE":
                index = 0 if message.startswith("Creating") else 1
            elif step == "VERIFY":
                index = 2
            elif step in ("PUSH", "DONE"):
                index = 3
            else:
                return
            self._move(index)
        self.percent = min(self.percent, 100.0)

    def finish(self) -> None:
        self.complete = True
        self.stage = len(self.stages) - 1
        self.percent = 100.0

    def stage_states(self) -> list[str]:
        states: list[str] = []
        for index in range(len(self.stages)):
            if self.complete or index < self.stage:
                states.append("done")
            elif index == self.stage:
                states.append("active")
            else:
                states.append("pending")
        return states
