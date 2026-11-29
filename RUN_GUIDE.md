# Run the Intelligent Secure CI/CD Pipeline

## 1. Install prerequisites

- Python 3.10 or newer
- Git
- Trivy is included as `trivy.exe` in this Windows project ZIP. If Windows blocks it, right-click the file, open Properties, and select Unblock (if shown).

## 2. Open the project in PowerShell

```powershell
cd "$env:USERPROFILE\Downloads\shift_left_fixed\Major_Project"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Verify the bundled scanner from the project folder:

```powershell
.\trivy.exe --version
```

If PowerShell blocks virtual-environment activation, run this once in that terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## 3. Configure API credentials

Copy `.env.example` to `.env` and add your real Gemini key. Add a GitHub token only if you want the application to push a remediation branch.

```powershell
Copy-Item .env.example .env
notepad .env
```

Example format (replace the placeholders; do not include quotes):

```dotenv
GEMINI_API_KEY=YOUR_REAL_GEMINI_API_KEY
GEMINI_MODEL=gemini-3.5-flash-lite
GITHUB_TOKEN=YOUR_GITHUB_PAT
```

The `.env` file is ignored by Git. Never upload it, commit it, or paste the real key into chat. If a real key was already committed or shared, revoke it and create a replacement.

## 4. Start the dashboard

```powershell
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## 5. What the automated remediation now does

1. Clones the submitted GitHub repository into a temporary workspace.
2. Runs Trivy and reads the actual vulnerability/secret findings.
3. Sends the findings and only the affected target files to Gemini. Detected credentials are redacted before source text is sent.
4. Gemini returns complete proposed file contents. The application accepts patches only for files named by Trivy, validates paths, and checks Python syntax before writing.
5. Runs project checks and a fresh Trivy scan against the modified workspace.
6. Pushes only if the post-fix scan has no CRITICAL or HIGH findings. It pushes to a new remediation branch, never force-pushes, and never falls back to pushing directly to the default branch.

A patch recommendation is not proof of a fix. The fresh Trivy scan is the security gate. If findings remain, the update is rejected and nothing is pushed. Secret removal does not revoke an exposed credential; rotate it at its provider.

## Important notes

- The Gemini API key must have access to the configured model and the Google Interactions API used by this project. If the model/API is unavailable, the app reports the error instead of pretending AI remediation happened.
- The included `vulnerable_app.py` is an intentionally vulnerable scanner test fixture. Keep it for the demo only; do not deploy it as a real application.
- Trivy is not a general-purpose SAST engine. SQL injection, command injection, and similar code flaws require a SAST scanner such as Semgrep; this automated patch flow currently targets the files and findings returned by Trivy.
