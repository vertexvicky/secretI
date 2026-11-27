# secretI

**secretI** is an enterprise secret discovery and git-history remediation tool. It scans full repository history, evaluates each unique candidate individually with human-in-the-loop governance, and surgically removes only approved credentials while leaving decoys, placeholders, and public identifiers untouched.

## Key Capabilities

- **Multi-Source Ingestion:** Scan a **Local Directory / Git Repo**, upload a **Project Archive (`.zip`)**, or clone a **GitHub Repository URL** (with optional token support for private repositories).
- **Full Git History Scanning:** Inspects all commits across repository history using pattern matching, entropy analysis, `detect-secrets`, and optional `gitleaks` integration, deduplicating repeated values across files and commits.
- **Deterministic Policy Rules:** Automatically keeps placeholders, environment variable references (`os.getenv`, `process.env`), lockfile hashes, data URIs, and documentation/example files without external API calls.
- **Individual Risk Review:** Sends only masked values (`first4...last2`) and masked context to the configured Gemini model. Low-confidence, invalid, or timed-out responses safely default to `NEEDS_HUMAN`.
- **Optional GitHub Token Liveness:** When enabled, performs a read-only check against `https://api.github.com/user` (`LIVE` / `INVALID` / `NOT_CHECKED`) without altering the review recommendation.
- **Safe History Remediation & Verification:**
  - Never mutates your original repository in place; operates on a fresh clone after creating a `git clone --mirror` backup in `./secreti_backup/<timestamp>/`.
  - Replaces only approved values inline (`***REMOVED***`) without deleting files.
  - Automatically adds unprotected sensitive files (`.env`, `.env.*`, `.secrets`, `*.pem`, etc.) to `.gitignore` and generates `.env*.example` templates with variable names only.
  - Verifies that approved secrets are absent from full history, unapproved/kept values remain intact, commit count is unchanged, and Python syntax compiles cleanly—restoring from backup automatically if any check fails.
  - Exports a downloadable **Cleaned Project (`.zip`)** or pushes with automatic fallback to `secreti-clean` if the primary branch is protected.

## Project Structure

- `app.py` — Streamlit web application (Light/Dark themes, live progress panel, approval gate, verification report, and activity log).
- `secreti/` — Core engine (`scanner.py`, `prefilter.py`, `reviewer.py`, `liveness.py`, `rewriter.py`, `verifier.py`, `sources.py`, `progress.py`, `agent.py`, `utils.py`).
- `requirements.txt` — Python dependencies.

## Setup

Create and activate a virtual environment, then install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Configuration (`.env` or Environment Variables)

The review service reads `GEMINI_API_KEY` and `GEMINI_MODEL` from your environment or a gitignored `.env` file in the project root (there is no hardcoded default model).

1. Set your API key:
   ```powershell
   $env:GEMINI_API_KEY = "YOUR_API_KEY"
   ```

2. List available models supporting `generateContent`:
   ```powershell
   $resp = Invoke-RestMethod -Uri "https://generativelanguage.googleapis.com/v1beta/models?key=$env:GEMINI_API_KEY"
   $resp.models | Where-Object { $_.supportedGenerationMethods -contains "generateContent" } | Select-Object name, displayName
   ```

3. Set `GEMINI_MODEL` to your chosen model ID (without the `models/` prefix), or store both in `.env`:
   ```env
   GEMINI_API_KEY="YOUR_API_KEY"
   GEMINI_MODEL="<selected-model-id>"
   ```

## Running the App

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

## Security Reminder

Rewriting git history removes exposed credentials from repository commits, but **does not revoke exposure**. Always rotate and revoke any real leaked secret at its provider immediately.
