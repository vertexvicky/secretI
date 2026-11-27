from __future__ import annotations

import requests

from secreti.utils import AgentLogger, Finding

GITHUB_USER_ENDPOINT = "https://api.github.com/user"


def check_liveness(
    finding: Finding,
    logger: AgentLogger | None = None,
    timeout: float = 5.0,
) -> str:
    if finding.key_type != "github_token":
        finding.liveness = "NOT_CHECKED"
        return finding.liveness

    try:
        resp = requests.get(
            GITHUB_USER_ENDPOINT,
            headers={
                "Authorization": f"Bearer {finding.value}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "secretI",
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            finding.liveness = "LIVE"
        elif resp.status_code == 401:
            finding.liveness = "INVALID"
        else:
            finding.liveness = "NOT_CHECKED"
    except requests.RequestException:
        finding.liveness = "NOT_CHECKED"
        if logger:
            logger.log(
                "LIVENESS",
                f"Liveness check timed out or failed for {finding.masked_value}; marked NOT_CHECKED",
                level="WARN",
            )
        return finding.liveness

    if logger:
        logger.log(
            "LIVENESS",
            f"{finding.masked_value} ({finding.key_type}) -> {finding.liveness}",
        )
    return finding.liveness


def run_liveness_checks(
    findings: list[Finding],
    logger: AgentLogger | None = None,
    timeout: float = 5.0,
) -> list[Finding]:
    if logger:
        logger.log("LIVENESS", f"Running optional liveness checks on {len(findings)} findings")
    for finding in findings:
        check_liveness(finding, logger=logger, timeout=timeout)
    return findings
