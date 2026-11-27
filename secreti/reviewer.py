from __future__ import annotations

import json
import os
import re
from typing import Any

import requests

from secreti.prefilter import check_prefilter
from secreti.utils import AgentLogger, Finding, mask_text

GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)

VALID_VERDICTS = {"REMOVE", "KEEP", "NEEDS_HUMAN"}


class GeminiConfigError(RuntimeError):
    pass


def get_gemini_config() -> tuple[str, str]:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "").strip()
    missing: list[str] = []
    if not api_key:
        missing.append("GEMINI_API_KEY")
    if not model:
        missing.append("GEMINI_MODEL")
    if missing:
        raise GeminiConfigError(
            "Missing required environment variable(s): "
            + ", ".join(missing)
            + ". Set both GEMINI_API_KEY and GEMINI_MODEL before running LLM review."
        )
    return api_key, model


def build_review_prompt(finding: Finding) -> str:
    context_lines = finding.context[:10]
    safe_context = [mask_text(line, [finding.value]) for line in context_lines]
    context_block = "\n".join(safe_context) if safe_context else "(no context available)"
    commit_count = max(1, len(finding.commits))

    gitignore_note = (
        "- Warning: file is a sensitive secret file not listed in .gitignore\n"
        if finding.gitignore_missing
        else ""
    )
    detected_by_str = ", ".join(finding.detected_by) or "builtin"

    prompt = (
        "You are a security engineer reviewing a potential secret found in a git repository.\n"
        "Decide whether this finding should be REMOVED from git history, KEPT, or NEEDS_HUMAN.\n\n"
        "Rules:\n"
        "- Public-by-design identifiers are KEEP: Firebase web apiKey, Google Maps browser keys, "
        "Stripe publishable keys (pk_*), analytics IDs, OAuth client IDs (not client secrets).\n"
        "- Test, dummy, or example values are KEEP.\n"
        "- Real-looking private credentials (AWS secrets, private keys, DB passwords, live tokens, "
        "webhooks, sk_live_) are REMOVE.\n"
        "- If confidence is below 0.7 or context is insufficient, answer NEEDS_HUMAN.\n"
        "- Never invent evidence; quote only the provided context.\n"
        "- When uncertain, ALWAYS choose NEEDS_HUMAN, never REMOVE.\n\n"
        "Return ONLY a strict JSON object with these exact keys:\n"
        '{"verdict":"REMOVE|KEEP|NEEDS_HUMAN","confidence":0.0,"reason":"one or two sentences",'
        '"evidence":["quoted context lines"],"is_public_by_design":false}\n\n'
        f"Finding:\n"
        f"- Masked value: {finding.masked_value}\n"
        f"- Key type: {finding.key_type}\n"
        f"- File path: {finding.file_path}\n"
        f"- Commit count: {commit_count}\n"
        f"- Detected by: {detected_by_str}\n"
        f"{gitignore_note}"
        f"- Masked context (up to 10 lines):\n{context_block}\n"
    )
    return mask_text(prompt, [finding.value])


def _extract_text_from_gemini_response(data: dict[str, Any]) -> str:
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("No candidates in Gemini response")
    content = candidates[0].get("content", {})
    parts = content.get("parts", [])
    if not isinstance(parts, list) or not parts:
        raise ValueError("No parts in Gemini response")
    texts = [p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
    combined = "".join(texts).strip()
    if not combined:
        raise ValueError("Empty text in Gemini response")
    return combined


def parse_review_json(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    fence_match = re.match(r"^```(?:json)?\s*([\s\S]*?)\s*```$", cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    obj = json.loads(cleaned)
    if not isinstance(obj, dict):
        raise ValueError("Response is not a JSON object")

    verdict = obj.get("verdict")
    if verdict not in VALID_VERDICTS:
        raise ValueError("Invalid verdict value")

    confidence = obj.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("Invalid confidence type")
    confidence_f = float(confidence)
    if confidence_f < 0.0 or confidence_f > 1.0:
        raise ValueError("Confidence out of range")

    reason = obj.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Invalid reason")

    evidence = obj.get("evidence")
    if not isinstance(evidence, list) or not all(isinstance(x, str) for x in evidence):
        raise ValueError("Invalid evidence list")

    is_public = obj.get("is_public_by_design")
    if not isinstance(is_public, bool):
        raise ValueError("Invalid is_public_by_design flag")

    return {
        "verdict": verdict,
        "confidence": confidence_f,
        "reason": reason.strip(),
        "evidence": evidence,
        "is_public_by_design": is_public,
    }


def _call_gemini(
    prompt: str,
    api_key: str,
    model: str,
    timeout: float = 30.0,
    include_generation_config: bool = True,
) -> requests.Response:
    url = GEMINI_ENDPOINT_TEMPLATE.format(model=model)
    payload: dict[str, Any] = {
        "contents": [{"parts": [{"text": prompt}]}],
    }
    if include_generation_config:
        payload["generationConfig"] = {
            "responseMimeType": "application/json",
            "temperature": 0,
        }
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
    }
    return requests.post(url, headers=headers, json=payload, timeout=timeout)


def review_finding(
    finding: Finding,
    logger: AgentLogger | None = None,
    timeout: float = 30.0,
) -> Finding:
    api_key, model = get_gemini_config()
    prompt = build_review_prompt(finding)

    if len(finding.value) >= 6 and finding.value in prompt:
        raise RuntimeError("Safety violation: unmasked secret detected in review prompt")

    parsed: dict[str, Any] | None = None
    last_error_reason = "model output invalid"
    use_gen_config = True

    for attempt in range(2):
        try:
            resp = _call_gemini(
                prompt=prompt,
                api_key=api_key,
                model=model,
                timeout=timeout,
                include_generation_config=use_gen_config,
            )
            if resp.status_code == 400 and use_gen_config:
                use_gen_config = False
                if logger:
                    logger.log(
                        "REVIEW",
                        f"API rejected generationConfig for {finding.masked_value}; retrying without it",
                        level="WARN",
                    )
                resp = _call_gemini(
                    prompt=prompt,
                    api_key=api_key,
                    model=model,
                    timeout=timeout,
                    include_generation_config=False,
                )

            if resp.status_code != 200:
                last_error_reason = f"Gemini HTTP error {resp.status_code}"
                if logger:
                    logger.log(
                        "REVIEW",
                        f"HTTP {resp.status_code} reviewing {finding.masked_value} (attempt {attempt + 1})",
                        level="WARN",
                    )
                continue

            raw_text = _extract_text_from_gemini_response(resp.json())
            parsed = parse_review_json(raw_text)
            break
        except requests.Timeout:
            last_error_reason = "Gemini request timed out"
            if logger:
                logger.log(
                    "REVIEW",
                    f"Timeout reviewing {finding.masked_value} (attempt {attempt + 1})",
                    level="WARN",
                )
        except requests.RequestException as exc:
            last_error_reason = f"Gemini network error: {type(exc).__name__}"
            if logger:
                logger.log(
                    "REVIEW",
                    f"Network error reviewing {finding.masked_value} (attempt {attempt + 1})",
                    level="WARN",
                )
        except (ValueError, KeyError, json.JSONDecodeError):
            last_error_reason = "model output invalid"
            if logger:
                logger.log(
                    "REVIEW",
                    f"Invalid JSON from model for {finding.masked_value} (attempt {attempt + 1})",
                    level="WARN",
                )

    if parsed is None:
        finding.verdict = "NEEDS_HUMAN"
        finding.confidence = 0.0
        finding.reason = last_error_reason
        finding.evidence = []
        finding.is_public_by_design = False
        if logger:
            logger.log(
                "REVIEW",
                f"NEEDS_HUMAN {finding.masked_value}: {finding.reason}",
                level="WARN",
            )
        return finding

    verdict = parsed["verdict"]
    confidence = parsed["confidence"]
    reason = mask_text(parsed["reason"], [finding.value])
    evidence = [mask_text(e, [finding.value]) for e in parsed["evidence"]]
    is_public = parsed["is_public_by_design"]

    if confidence < 0.7 and verdict != "NEEDS_HUMAN":
        verdict = "NEEDS_HUMAN"
        reason = f"Low confidence ({confidence:.2f}): {reason}"

    would_keep, prefilter_reason = check_prefilter(finding)
    if verdict == "REMOVE" and would_keep:
        verdict = "NEEDS_HUMAN"
        reason = f"Downgraded from REMOVE (pre-filter would KEEP: {prefilter_reason}). {reason}"
        if logger:
            logger.log(
                "REVIEW",
                f"Override: downgraded {finding.masked_value} from REMOVE to NEEDS_HUMAN",
                level="WARN",
            )

    finding.verdict = verdict
    finding.confidence = confidence
    finding.reason = reason
    finding.evidence = evidence
    finding.is_public_by_design = is_public

    if logger:
        logger.log(
            "REVIEW",
            f"{finding.verdict} ({finding.confidence:.2f}) {finding.masked_value} "
            f"[{finding.file_path}]: {finding.reason}",
        )
    return finding


def review_findings(
    findings: list[Finding],
    logger: AgentLogger | None = None,
    timeout: float = 30.0,
) -> list[Finding]:
    get_gemini_config()
    if logger:
        logger.log("REVIEW", f"Reviewing {len(findings)} findings individually with Gemini")
    for finding in findings:
        review_finding(finding, logger=logger, timeout=timeout)
    return findings
