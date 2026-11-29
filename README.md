# Intelligent Secure CI/CD Pipeline with Shift-Left Security using Generative AI

A Flask dashboard and Jenkins pipeline that use Trivy findings as input to Gemini-powered file remediation. Gemini proposes complete updated contents for only the files identified by Trivy. The application validates patch paths and Python syntax, runs project checks, and then performs a fresh Trivy scan. The fresh scan—not the model's explanation—decides whether the security gate passes.

See [RUN_GUIDE.md](RUN_GUIDE.md) for Windows PowerShell setup and API configuration.

## Main components

- `app.py` — Flask dashboard, repository analysis, validation, security gate, and safe remediation-branch push.
- `ai_patch_engine.py` — Gemini patch generation, secret redaction, path validation, and atomic file updates.
- `ai_security_analyzer.py` — AI explanation/report generation.
- `remediate.py` — command-line remediation entry point for Jenkins.
- `Jenkinsfile` — scan, AI remediation, post-remediation scan, and security gate stages.
- `vulnerable_app.py` — intentionally vulnerable scanner demonstration fixture; do not deploy it.

## Security behavior

- Missing/failed Gemini API access fails remediation; no fake AI success is reported.
- Only Trivy target files can be patched by the AI patch engine.
- Detected secret values are redacted before source text is sent to Gemini.
- Python patches must compile before they are written.
- CRITICAL/HIGH findings after the fresh scan block GitHub push/deployment.
- GitHub updates are pushed to a new branch without force-pushing or falling back to the default branch.
- A detected leaked credential still must be revoked/rotated with its provider.

## Limitations

Trivy filesystem vulnerability/secret scanning is not full SAST. For SQL injection, command injection, and other source-level weaknesses, add and gate a SAST scanner such as Semgrep.
