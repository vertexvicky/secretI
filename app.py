from __future__ import annotations

import os
import time
from pathlib import Path

import pandas as pd
import streamlit as st

from secreti.agent import SecretIAgent, RewriteReport, ScanResult
from secreti.progress import ProgressTracker, format_corporate_entry
from secreti.reviewer import GeminiConfigError
from secreti.sources import (
    create_clean_zip_bytes,
    prepare_github_repo,
    prepare_local_repo,
    prepare_zip_repo,
)
from secreti.utils import load_dotenv
from tests.make_fixture import create_fixture_repo

load_dotenv()

DEFAULT_DEMO_REPO = str((Path.cwd() / "demo_fixture_repo").resolve())
DEFAULT_DEMO_BARE = str((Path.cwd() / "demo_bare_remote.git").resolve())
SAMPLE_PROJECTS_DIR = (Path.cwd() / "tests" / "projects").resolve()

st.set_page_config(
    page_title="secretI | Enterprise Secret Remediation",
    page_icon="🔐",
    layout="wide",
)


def _inject_theme_css(theme_mode: str) -> None:
    if theme_mode == "Dark":
        vars_block = """
        :root {
            --kr-bg: #0b1120;
            --kr-surface: #111827;
            --kr-surface-alt: #1e293b;
            --kr-border: #334155;
            --kr-text: #f8fafc;
            --kr-muted: #94a3b8;
            --kr-accent: #2563eb;
            --kr-accent-hover: #1d4ed8;
            --kr-pass-bg: rgba(34, 197, 94, 0.14);
            --kr-pass-fg: #4ade80;
            --kr-fail-bg: rgba(239, 68, 68, 0.14);
            --kr-fail-fg: #f87171;
            --kr-warn-bg: rgba(245, 158, 11, 0.14);
            --kr-warn-fg: #fbbf24;
            --kr-log-bg: #090d16;
            --kr-chip-bg: #1e293b;
        }
        """
    else:
        vars_block = """
        :root {
            --kr-bg: #f8fafc;
            --kr-surface: #ffffff;
            --kr-surface-alt: #f1f5f9;
            --kr-border: #cbd5e1;
            --kr-text: #0f172a;
            --kr-muted: #475569;
            --kr-accent: #1d4ed8;
            --kr-accent-hover: #1e40af;
            --kr-pass-bg: rgba(22, 163, 74, 0.10);
            --kr-pass-fg: #15803d;
            --kr-fail-bg: rgba(220, 38, 38, 0.10);
            --kr-fail-fg: #b91c1c;
            --kr-warn-bg: rgba(217, 119, 6, 0.10);
            --kr-warn-fg: #b45309;
            --kr-log-bg: #f1f5f9;
            --kr-chip-bg: #e2e8f0;
        }
        """

    css = f"""
    <style>
    {vars_block}
    .stApp, [data-testid="stAppViewContainer"] {{
        background-color: var(--kr-bg);
        color: var(--kr-text);
    }}
    [data-testid="stHeader"] {{
        background-color: transparent;
    }}
    [data-testid="stSidebar"] {{
        background-color: var(--kr-surface);
        border-right: 1px solid var(--kr-border);
        color: var(--kr-text);
    }}
    [data-testid="stSidebar"] * {{
        color: var(--kr-text);
    }}
    h1, h2, h3, h4, p, span, label, [data-testid="stWidgetLabel"] p {{
        color: var(--kr-text);
    }}
    .kr-muted {{
        color: var(--kr-muted) !important;
        font-size: 0.92rem;
    }}
    [data-baseweb="input"], [data-baseweb="base-input"] {{
        background-color: var(--kr-surface) !important;
        border: 1px solid var(--kr-border) !important;
        border-radius: 8px !important;
    }}
    [data-baseweb="input"] input, [data-baseweb="base-input"] input, textarea {{
        background-color: var(--kr-surface) !important;
        color: var(--kr-text) !important;
        -webkit-text-fill-color: var(--kr-text) !important;
    }}
    [data-testid="stFileUploaderDropzone"] {{
        background-color: var(--kr-surface) !important;
        border: 1.5px dashed var(--kr-border) !important;
        border-radius: 10px !important;
        color: var(--kr-text) !important;
    }}
    [data-baseweb="tab-list"] {{
        gap: 0.4rem;
        border-bottom: 1px solid var(--kr-border);
    }}
    [data-baseweb="tab"] {{
        background-color: var(--kr-surface-alt) !important;
        color: var(--kr-muted) !important;
        border: 1px solid var(--kr-border) !important;
        border-bottom: none !important;
        border-radius: 8px 8px 0 0 !important;
        padding: 0.45rem 1rem !important;
        font-weight: 600 !important;
    }}
    [data-baseweb="tab"][aria-selected="true"] {{
        background-color: var(--kr-surface) !important;
        color: var(--kr-accent) !important;
        border-top: 2px solid var(--kr-accent) !important;
    }}
    [data-testid="stMetric"] {{
        background-color: var(--kr-surface);
        border: 1px solid var(--kr-border);
        border-radius: 10px;
        padding: 0.85rem 1rem;
    }}
    [data-testid="stMetricLabel"] p {{
        color: var(--kr-muted) !important;
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        text-transform: uppercase;
        letter-spacing: 0.03em;
    }}
    [data-testid="stMetricValue"] {{
        color: var(--kr-text) !important;
    }}
    [data-testid="stExpander"] {{
        background-color: var(--kr-surface);
        border: 1px solid var(--kr-border);
        border-radius: 10px;
    }}
    button[kind="primary"] {{
        background-color: var(--kr-accent) !important;
        border-color: var(--kr-accent) !important;
        color: #ffffff !important;
        font-weight: 600 !important;
        border-radius: 8px !important;
    }}
    button[kind="primary"]:hover {{
        background-color: var(--kr-accent-hover) !important;
        border-color: var(--kr-accent-hover) !important;
    }}
    button[kind="secondary"], [data-testid="stDownloadButton"] button {{
        background-color: var(--kr-surface) !important;
        border: 1px solid var(--kr-border) !important;
        color: var(--kr-text) !important;
        font-weight: 600 !important;
        border-radius: 8px !important;
    }}
    .kr-hero {{
        background: var(--kr-surface);
        border: 1px solid var(--kr-border);
        border-radius: 12px;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1.25rem;
    }}
    .kr-hero-title {{
        font-size: 1.75rem;
        font-weight: 700;
        color: var(--kr-text);
        margin: 0 0 0.25rem 0;
        letter-spacing: -0.02em;
    }}
    .kr-chip-row {{
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        margin-top: 0.75rem;
    }}
    .kr-chip {{
        background: var(--kr-chip-bg);
        border: 1px solid var(--kr-border);
        color: var(--kr-text);
        border-radius: 999px;
        padding: 0.22rem 0.75rem;
        font-size: 0.78rem;
        font-weight: 600;
    }}
    .kr-chip-ok {{
        background: var(--kr-pass-bg);
        border-color: var(--kr-pass-fg);
        color: var(--kr-pass-fg);
    }}
    .kr-chip-warn {{
        background: var(--kr-warn-bg);
        border-color: var(--kr-warn-fg);
        color: var(--kr-warn-fg);
    }}
    .kr-section-title {{
        font-size: 1.15rem;
        font-weight: 700;
        color: var(--kr-text);
        margin: 1rem 0 0.5rem 0;
        padding-bottom: 0.35rem;
        border-bottom: 1px solid var(--kr-border);
    }}
    .kr-badge-pass {{
        background: var(--kr-pass-bg);
        color: var(--kr-pass-fg);
        border: 1px solid var(--kr-pass-fg);
        border-radius: 8px;
        padding: 0.55rem 0.85rem;
        margin-bottom: 0.5rem;
        font-weight: 600;
    }}
    .kr-badge-fail {{
        background: var(--kr-fail-bg);
        color: var(--kr-fail-fg);
        border: 1px solid var(--kr-fail-fg);
        border-radius: 8px;
        padding: 0.55rem 0.85rem;
        margin-bottom: 0.5rem;
        font-weight: 600;
    }}
    .kr-log-box {{
        background: var(--kr-log-bg);
        border: 1px solid var(--kr-border);
        border-radius: 10px;
        padding: 0.85rem 1rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.81rem;
        line-height: 1.5;
        max-height: 320px;
        overflow-y: auto;
        white-space: pre-wrap;
        color: var(--kr-text);
    }}
    [data-testid="stAlert"],
    [data-testid="stAlert"] > div,
    [data-testid="stAlertContainer"],
    [data-testid="stAlert"] [role="alert"] {{
        background-color: var(--kr-surface) !important;
        color: var(--kr-text) !important;
    }}
    [data-testid="stAlert"] {{
        border: 1px solid var(--kr-border) !important;
        border-left: 4px solid var(--kr-accent) !important;
        border-radius: 8px !important;
        overflow: hidden !important;
    }}
    [data-testid="stAlert"] *, [data-testid="stAlert"] p {{
        color: var(--kr-text) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentError"]) {{
        border-left-color: var(--kr-fail-fg) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentError"]) > div,
    [data-testid="stAlert"]:has([data-testid="stAlertContentError"]) [role="alert"] {{
        background-color: var(--kr-fail-bg) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) {{
        border-left-color: var(--kr-pass-fg) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) > div,
    [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) [role="alert"] {{
        background-color: var(--kr-pass-bg) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) {{
        border-left-color: var(--kr-warn-fg) !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) > div,
    [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) [role="alert"] {{
        background-color: var(--kr-warn-bg) !important;
    }}
    code, pre, [data-testid="stMarkdownContainer"] code {{
        background-color: var(--kr-surface-alt) !important;
        color: var(--kr-text) !important;
        border: 1px solid var(--kr-border) !important;
        border-radius: 5px !important;
        padding: 0.1rem 0.35rem !important;
    }}
    div[data-baseweb="input"] > div, div[data-baseweb="base-input"] {{
        background-color: var(--kr-surface) !important;
    }}
    input::placeholder, textarea::placeholder {{
        color: var(--kr-muted) !important;
        -webkit-text-fill-color: var(--kr-muted) !important;
    }}
    [data-testid="stCheckbox"] label, [data-testid="stCheckbox"] label span, [data-testid="stCheckbox"] p {{
        color: var(--kr-text) !important;
    }}
    label[data-baseweb="checkbox"] > span:first-child {{
        border-color: var(--kr-muted) !important;
    }}
    [data-testid="stRadio"] label, [data-testid="stRadio"] p {{
        color: var(--kr-text) !important;
    }}
    button p, button span, button div {{
        color: inherit !important;
    }}
    button[kind="primary"] {{
        color: #ffffff !important;
    }}
    button[kind="secondary"], [data-testid="stDownloadButton"] button {{
        color: var(--kr-text) !important;
    }}
    [data-testid="stExpander"] details {{
        background-color: var(--kr-surface) !important;
    }}
    [data-testid="stExpander"] summary, [data-testid="stExpander"] summary * {{
        color: var(--kr-text) !important;
    }}
    [data-testid="stProgress"] p {{
        color: var(--kr-muted) !important;
    }}
    div[data-baseweb="progress-bar"] > div {{
        background-color: var(--kr-border) !important;
    }}
    div[data-baseweb="progress-bar"] > div > div {{
        background-color: var(--kr-accent) !important;
    }}
    [data-testid="stToast"] {{
        background-color: var(--kr-surface) !important;
        border: 1px solid var(--kr-border) !important;
        color: var(--kr-text) !important;
    }}
    [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {{
        color: var(--kr-muted) !important;
    }}
    .kr-timeline {{
        display: flex;
        flex-direction: column;
        gap: 0.35rem;
        margin: 0.6rem 0 0.8rem 0;
    }}
    .kr-stage {{
        display: flex;
        align-items: center;
        gap: 0.65rem;
        padding: 0.45rem 0.75rem;
        border: 1px solid var(--kr-border);
        border-radius: 8px;
        background: var(--kr-surface);
        color: var(--kr-muted);
        font-weight: 600;
        font-size: 0.9rem;
    }}
    .kr-stage-done {{
        color: var(--kr-pass-fg);
        border-color: var(--kr-pass-fg);
        background: var(--kr-pass-bg);
    }}
    .kr-stage-active {{
        color: var(--kr-accent);
        border-color: var(--kr-accent);
        animation: kr-pulse 1.6s ease-in-out infinite;
    }}
    .kr-dot {{
        width: 14px;
        height: 14px;
        border-radius: 50%;
        border: 2px solid currentColor;
        flex: 0 0 auto;
        box-sizing: border-box;
    }}
    .kr-dot-done {{
        background: currentColor;
    }}
    .kr-dot-active {{
        border-right-color: transparent;
        animation: kr-spin 0.8s linear infinite;
    }}
    .kr-empty {{
        background: var(--kr-surface);
        border: 1px dashed var(--kr-border);
        border-radius: 12px;
        padding: 1.4rem 1.5rem;
        color: var(--kr-muted);
        margin-top: 0.75rem;
    }}
    .kr-empty strong {{
        color: var(--kr-text);
    }}
    @keyframes kr-spin {{
        to {{ transform: rotate(360deg); }}
    }}
    @keyframes kr-pulse {{
        0%, 100% {{ box-shadow: 0 0 0 0 transparent; }}
        50% {{ box-shadow: 0 0 0 3px var(--kr-pass-bg); }}
    }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)


def _init_state() -> None:
    if "agent" not in st.session_state:
        st.session_state["agent"] = None
    if "scan_result" not in st.session_state:
        st.session_state["scan_result"] = None
    if "rewrite_report" not in st.session_state:
        st.session_state["rewrite_report"] = None
    if "repo_path" not in st.session_state:
        st.session_state["repo_path"] = DEFAULT_DEMO_REPO
    if "source_label" not in st.session_state:
        st.session_state["source_label"] = "project"
    if "log_lines" not in st.session_state:
        st.session_state["log_lines"] = []


def _escape_html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class _LiveProgress:
    def __init__(self, title: str, tracker: ProgressTracker) -> None:
        self.title = title
        self.tracker = tracker
        self.started = time.time()
        self.lines: list[str] = []
        with progress_area:
            self.status = st.status(title, expanded=True)
            with self.status:
                self.bar = st.progress(0)
                self.timeline = st.empty()
                self.feed = st.empty()
        self.render()

    def handle(self, entry) -> None:
        formatted = format_corporate_entry(entry.timestamp, entry.step, entry.message)
        if formatted is None:
            return
        self.lines.append(formatted)
        st.session_state["log_lines"].append(formatted)
        self.tracker.advance(entry.step, entry.message)
        self.render()

    def render(self) -> None:
        elapsed = int(time.time() - self.started)
        percent = int(max(0, min(100, self.tracker.percent)))
        stage_name = self.tracker.stages[self.tracker.stage]
        self.bar.progress(percent, text=f"{stage_name}  |  {percent}%  |  {elapsed}s")
        rows = []
        for name, state in zip(self.tracker.stages, self.tracker.stage_states()):
            rows.append(
                f'<div class="kr-stage kr-stage-{state}"><span class="kr-dot kr-dot-{state}"></span>{name}</div>'
            )
        self.timeline.markdown(
            '<div class="kr-timeline">' + "".join(rows) + "</div>", unsafe_allow_html=True
        )
        recent = "\n".join(_escape_html(line) for line in self.lines[-12:])
        self.feed.markdown(f'<div class="kr-log-box">{recent}</div>', unsafe_allow_html=True)
        self.status.update(label=f"{self.title}  ({elapsed}s)", state="running", expanded=True)

    def finish(self, ok: bool, label: str) -> None:
        if ok:
            self.tracker.finish()
        self.render()
        self.status.update(
            label=label,
            state="complete" if ok else "error",
            expanded=not ok,
        )


def _load_local(path_text: str, logger):
    raw = path_text.strip().strip('"').strip("'")
    if raw:
        candidate = Path(raw)
        if candidate.resolve() == Path(DEFAULT_DEMO_REPO).resolve() and not candidate.exists():
            logger.log("SOURCE", "Preparing demo workspace")
            create_fixture_repo(DEFAULT_DEMO_REPO, bare_remote_dir=DEFAULT_DEMO_BARE)
    return prepare_local_repo(path_text, logger=logger)


def _run_scan_pipeline(source_loader, run_liveness: bool, label: str) -> None:
    st.session_state["rewrite_report"] = None
    st.session_state["scan_result"] = None
    st.session_state["log_lines"] = []

    live = _LiveProgress("Scanning repository", ProgressTracker("scan"))
    agent = SecretIAgent(on_log=live.handle)
    st.session_state["agent"] = agent
    try:
        agent.logger.log("SOURCE", "Preparing workspace")
        resolved_repo = source_loader(agent.logger)
        scan_res = agent.scan_and_review(resolved_repo, run_liveness=run_liveness)
        st.session_state["scan_result"] = scan_res
        st.session_state["source_label"] = label
        live.finish(True, f"Scan complete - {len(scan_res.findings)} findings ready for review")
        st.toast("Scan complete", icon="✅")
    except GeminiConfigError as exc:
        live.finish(False, "Configuration required")
        st.error(str(exc))
    except Exception as exc:
        live.finish(False, "Scan could not be completed")
        st.error(f"Scan failed: {agent.logger.redact(str(exc))}")


_init_state()

has_key = bool(os.environ.get("GEMINI_API_KEY", "").strip())
model_val = os.environ.get("GEMINI_MODEL", "").strip()
service_ready = has_key and bool(model_val)

with st.sidebar:
    st.markdown("### Workspace Settings")
    theme_mode = st.radio("Appearance", options=["Light", "Dark"], horizontal=True)
    _inject_theme_css(theme_mode)

    st.divider()
    st.markdown("### Service Status")
    st.write(f"Analysis Service: **{'Ready' if service_ready else 'Configuration Required'}**")

    st.divider()
    st.markdown("### Sample Workspaces")
    if st.button("Generate Demo Workspace", use_container_width=True):
        create_fixture_repo(DEFAULT_DEMO_REPO, bare_remote_dir=DEFAULT_DEMO_BARE)
        st.session_state["repo_path"] = DEFAULT_DEMO_REPO
        st.success("Demo workspace ready.")

    if SAMPLE_PROJECTS_DIR.exists():
        sample_dirs = sorted(p for p in SAMPLE_PROJECTS_DIR.iterdir() if p.is_dir())
        if sample_dirs:
            st.caption("Reference Repositories")
            for sp in sample_dirs:
                if st.button(f"Load {sp.name}", use_container_width=True):
                    st.session_state["repo_path"] = str(sp)

env_chip_cls = "kr-chip kr-chip-ok" if service_ready else "kr-chip kr-chip-warn"
env_chip_txt = "Analysis Service: Ready" if service_ready else "Analysis Service: Configuration Required"
st.markdown(
    f"""
    <div class="kr-hero">
        <div class="kr-hero-title">secretI</div>
        <div class="kr-muted">
            Enterprise secret discovery, risk assessment, and controlled history remediation with human-in-the-loop governance.
        </div>
        <div class="kr-chip-row">
            <span class="{env_chip_cls}">{env_chip_txt}</span>
            <span class="kr-chip">Scope: Full Repository History</span>
            <span class="kr-chip">Governance: Isolated Remediation &amp; Backup</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div class="kr-section-title">1. Select Repository Source</div>', unsafe_allow_html=True)
tab_local, tab_zip, tab_github = st.tabs(["Local Directory / Repo", "Upload Project (.zip)", "GitHub Repository URL"])
progress_area = st.container()

with tab_local:
    c1, c2 = st.columns([3, 1])
    with c1:
        repo_path_input = st.text_input(
            "Local Repository or Folder Path",
            value=st.session_state["repo_path"],
            placeholder="C:\\path\\to\\your\\project",
        )
        st.session_state["repo_path"] = repo_path_input
    with c2:
        liveness_local = st.checkbox("Check GitHub token liveness", value=False, key="live_local")
        scan_local_btn = st.button("Scan Local Path", type="primary", use_container_width=True)
    if scan_local_btn:
        _run_scan_pipeline(
            lambda lg: _load_local(repo_path_input, lg),
            run_liveness=liveness_local,
            label=Path(repo_path_input.strip() or "local_project").name or "local_project",
        )

with tab_zip:
    z1, z2 = st.columns([3, 1])
    with z1:
        uploaded_zip = st.file_uploader(
            "Upload Project Archive (.zip)",
            type=["zip"],
            help="Upload any zipped git repository or source folder.",
        )
    with z2:
        liveness_zip = st.checkbox("Check GitHub token liveness", value=False, key="live_zip")
        scan_zip_btn = st.button(
            "Scan Uploaded ZIP",
            type="primary",
            use_container_width=True,
            disabled=uploaded_zip is None,
        )
    if scan_zip_btn and uploaded_zip is not None:
        zip_bytes = uploaded_zip.getvalue()
        zip_name = uploaded_zip.name
        _run_scan_pipeline(
            lambda lg: prepare_zip_repo(zip_bytes, filename=zip_name, logger=lg),
            run_liveness=liveness_zip,
            label=Path(zip_name).stem or "zip_project",
        )

with tab_github:
    g1, g2, g3 = st.columns([2, 1.5, 1])
    with g1:
        github_url = st.text_input(
            "GitHub Repository URL",
            placeholder="https://github.com/org/repository",
        )
    with g2:
        github_token = st.text_input(
            "Access Token (optional, private repos)",
            type="password",
            placeholder="ghp_... or github_pat_...",
        )
    with g3:
        liveness_gh = st.checkbox("Check GitHub token liveness", value=False, key="live_gh")
        scan_gh_btn = st.button("Clone & Scan GitHub", type="primary", use_container_width=True)
    if scan_gh_btn:
        _run_scan_pipeline(
            lambda lg: prepare_github_repo(github_url, token=github_token, logger=lg),
            run_liveness=liveness_gh,
            label=github_url.rstrip("/").split("/")[-1].removesuffix(".git") or "github_repo",
        )

scan_res: ScanResult | None = st.session_state.get("scan_result")

if scan_res is None and st.session_state.get("rewrite_report") is None:
    st.markdown(
        '<div class="kr-empty"><strong>No scan results yet.</strong><br>'
        "Choose a repository source above and start a scan. Progress, findings, and the "
        "approval workflow will appear here.</div>",
        unsafe_allow_html=True,
    )

if scan_res is not None:
    st.markdown('<div class="kr-section-title">2. Review & Approval Gate</div>', unsafe_allow_html=True)

    rows = []
    for f in scan_res.findings:
        rows.append(
            {
                "Approve": f.approved,
                "Credential (Masked)": f.masked_value,
                "Category": f.key_type,
                "File": f.file_path,
                "Repository Protection": "Not in .gitignore" if f.gitignore_missing else "Protected",
                "Recommendation": f.verdict,
                "Confidence": round(f.confidence, 2),
                "Rationale": f.reason,
                "Token Status": f.liveness,
                "Occurrences": len(f.locations),
            }
        )

    df = pd.DataFrame(rows)
    edited_df = st.data_editor(
        df,
        use_container_width=True,
        hide_index=True,
        disabled=[
            "Credential (Masked)",
            "Category",
            "File",
            "Repository Protection",
            "Recommendation",
            "Confidence",
            "Rationale",
            "Token Status",
            "Occurrences",
        ],
        key="findings_editor",
    )

    approved_indices = [
        int(i) for i, val in enumerate(edited_df["Approve"].tolist()) if bool(val)
    ]
    to_remove_cnt = len(approved_indices)
    unapproved_findings = [
        f for i, f in enumerate(scan_res.findings) if i not in set(approved_indices)
    ]
    needs_review_cnt = sum(1 for f in unapproved_findings if f.verdict == "NEEDS_HUMAN")
    kept_cnt = len(unapproved_findings) - needs_review_cnt
    missing_gitignore_cnt = sum(1 for f in scan_res.findings if f.gitignore_missing)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Approved to Remove", to_remove_cnt)
    k2.metric("Kept (Safe / Decoy)", kept_cnt)
    k3.metric("Needs Human Review", needs_review_cnt)
    k4.metric("Unprotected Secret Files", missing_gitignore_cnt)

    st.info(f"**{to_remove_cnt} to remove, {kept_cnt} kept, {needs_review_cnt} need your review**")

    with st.expander("Remote Synchronization Options", expanded=False):
        do_push = st.checkbox("Push rewritten history after verification passes", value=False)
        push_target = st.text_input(
            "Remote target (leave blank to use configured origin)",
            value="",
        )
        confirm_force_push = st.checkbox(
            "Confirm force-push to primary branch (if unchecked and rejected, pushes to secreti-clean)",
            value=False,
        )

    approve_clicked = st.button(
        "Approve and rewrite history",
        type="primary",
        disabled=len(scan_res.findings) == 0,
    )

    if approve_clicked:
        agent: SecretIAgent = st.session_state["agent"]
        live_fix = _LiveProgress("Applying remediation", ProgressTracker("remediation"))
        if hasattr(agent.logger, "set_listener"):
            agent.logger.set_listener(live_fix.handle)
        else:
            agent.logger._on_log = live_fix.handle
        try:
            report = agent.approve_and_rewrite(
                scan_result=scan_res,
                approved_indices=approved_indices,
                push_target=push_target.strip() or None,
                allow_force_push=confirm_force_push,
                do_push=do_push,
            )
            st.session_state["rewrite_report"] = report
            live_fix.finish(
                report.verification.passed,
                "Remediation complete - all checks passed"
                if report.verification.passed
                else "Verification failed - repository restored from backup",
            )
        except Exception as exc:
            live_fix.finish(False, "Remediation could not be completed")
            st.error(f"Rewrite failed: {agent.logger.redact(str(exc))}")

report: RewriteReport | None = st.session_state.get("rewrite_report")
if report is not None:
    st.markdown('<div class="kr-section-title">3. Verification & Remediation Report</div>', unsafe_allow_html=True)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric(
        "Commits (Before -> After)",
        f"{report.verification.before_commit_count} -> {report.verification.after_commit_count}",
    )
    m2.metric(
        "Approved Secrets (Before -> After)",
        f"{report.verification.before_secret_count} -> {report.verification.after_secret_count}",
    )
    m3.metric("Kept", report.kept_count)
    m4.metric("Needs Review", report.needs_human_count)

    for check in report.verification.checks:
        css_cls = "kr-badge-pass" if check.passed else "kr-badge-fail"
        icon = "PASS" if check.passed else "FAIL"
        st.markdown(
            f'<div class="{css_cls}">[{icon}] {check.name} — {check.detail}</div>',
            unsafe_allow_html=True,
        )

    if report.verification.passed:
        st.success(report.summary_line)
        clean_zip = create_clean_zip_bytes(report.rewrite.clone_dir, include_git=False)
        clean_label = st.session_state.get("source_label", "project")
        st.download_button(
            label="Download Cleaned Project (.zip)",
            data=clean_zip,
            file_name=f"{clean_label}-cleaned.zip",
            mime="application/zip",
        )
    else:
        st.error(
            f"Verification failed. Repository restored from backup at `{report.rewrite.backup_dir}`."
        )

    st.write(f"Backup path: `{report.rewrite.backup_dir}`")
    st.write(f"Rewritten clone path: `{report.rewrite.clone_dir}`")
    if report.rewrite.hardened_files:
        st.info(
            "Added sensitive file(s) to `.gitignore`: "
            + ", ".join(f"`{fp}`" for fp in report.rewrite.hardened_files)
        )

    if report.push is not None and report.push.attempted:
        if report.push.success:
            st.info(f"Push result: {report.push.message}")
        else:
            st.warning(f"Push result: {report.push.message}")

    if report.revoke_reminders:
        st.warning(
            "Rewriting git history does NOT undo exposure of a real leaked secret. "
            "Revoke and rotate every removed credential at its provider immediately:"
        )
        for item in report.revoke_reminders:
            st.markdown(f"- {item}")

st.markdown('<div class="kr-section-title">Agent Audit Log</div>', unsafe_allow_html=True)
log_lines: list[str] = st.session_state.get("log_lines", [])
if log_lines:
    escaped = "\n".join(
        line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        for line in log_lines
    )
    st.markdown(f'<div class="kr-log-box">{escaped}</div>', unsafe_allow_html=True)
else:
    st.caption("No audit log entries yet. Select a repository source above and start a scan.")
