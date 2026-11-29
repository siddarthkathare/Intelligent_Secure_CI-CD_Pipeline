"""Gemini-driven, validated file remediation for the Shift-Left CI/CD demo.

The model proposes complete file contents for files named by the Trivy report.
The application validates paths and Python syntax before writing anything. A
fresh Trivy scan remains the authority for whether remediation actually worked.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")


def _safe_relative_path(value: str) -> str:
    value = str(value or "").replace("\\", "/").strip()
    if not value or value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise ValueError("AI returned an empty or absolute file path")
    parts = [part for part in value.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise ValueError("AI returned an unsafe file path")
    return "/".join(parts)


def _model_text(result: dict) -> str:
    chunks = []
    for step in result.get("steps", []) or []:
        if step.get("type") == "model_output":
            for item in step.get("content", []) or []:
                if item.get("type") == "text" and item.get("text"):
                    chunks.append(item["text"])
    if not chunks and isinstance(result.get("output_text"), str):
        chunks.append(result["output_text"])
    return "\n".join(chunks).strip()


def _parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("Gemini did not return a JSON patch document")
    parsed = json.loads(text[start:end + 1])
    if not isinstance(parsed, dict) or not isinstance(parsed.get("patches"), list):
        raise ValueError("Gemini response must contain a patches array")
    return parsed


def _compact_findings(report: dict) -> list[dict]:
    findings = []
    for result in report.get("Results", []) or []:
        target = result.get("Target") or result.get("Class") or ""
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append({
                "type": "dependency_vulnerability",
                "file": target,
                "package": vuln.get("PkgName"),
                "installed_version": vuln.get("InstalledVersion"),
                "fixed_version": vuln.get("FixedVersion"),
                "cve": vuln.get("VulnerabilityID"),
                "severity": vuln.get("Severity"),
                "title": vuln.get("Title"),
                "description": (vuln.get("Description") or "")[:1200],
            })
        for secret in result.get("Secrets", []) or []:
            findings.append({
                "type": "exposed_secret",
                "file": target,
                "title": secret.get("Title"),
                "rule_id": secret.get("RuleID"),
                "severity": secret.get("Severity"),
                "line": secret.get("StartLine"),
                # Never send the detected secret value to the model.
                "secret_value": "[REDACTED]",
            })
    return findings


def generate_and_apply_ai_patches(project_directory: str, trivy_report: dict) -> list[str]:
    """Ask Gemini for file-level patches and apply only validated in-scope files."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is missing. Add it to Major Project/.env or set it in the environment; "
            "AI patching will not silently fall back to rule-based edits."
        )

    findings = _compact_findings(trivy_report)
    if not findings:
        return []

    root = Path(project_directory).resolve()
    target_names = sorted({str(item.get("file") or "").replace("\\", "/") for item in findings if item.get("file")})
    source_files = {}
    for raw_name in target_names:
        try:
            rel = _safe_relative_path(raw_name)
        except ValueError:
            continue
        path = (root / rel).resolve()
        if root not in path.parents or not path.is_file():
            continue
        if path.stat().st_size > 100_000:
            continue
        try:
            source_files[rel] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

    if not source_files:
        raise RuntimeError("Trivy identified findings, but no safe, readable target files were available for AI remediation.")

    # Keep original file bytes locally for exact replacement, but mask likely credentials
    # before any source text is sent to the external model.
    prompt_files = {}
    secret_patterns = [
        r"sk_test_[A-Za-z0-9_-]+",
        r"sk_live_[A-Za-z0-9_-]+",
        r"AIza[A-Za-z0-9_-]{20,}",
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"AKIA[0-9A-Z]{16}",
    ]
    for rel, content in source_files.items():
        safe_content = content
        for pattern in secret_patterns:
            safe_content = re.sub(pattern, "[REDACTED_SECRET]", safe_content)
        prompt_files[rel] = safe_content

    prompt = f'''You are a senior application-security engineer. Produce minimal, safe remediation patches for the supplied Trivy findings.

ACTUAL TRIVY FINDINGS (authoritative; do not invent anything):
{json.dumps(findings, indent=2)}

CURRENT CONTENTS OF THE ONLY FILES YOU MAY PATCH (credentials have been redacted):
{json.dumps(prompt_files, indent=2)}

REQUIREMENTS:
- Return ONLY JSON in this exact shape: {{"patches":[{{"file":"relative/path","updated_content":"the COMPLETE updated file text","reason":"brief explanation"}}]}}
- Patch only files listed in CURRENT CONTENTS. Use the exact relative file path.
- For dependency manifests, update the named dependency to a version at least as high as the greatest supplied FixedVersion for that package. Preserve unrelated dependencies and comments.
- For a detected secret, remove the literal secret and replace its use with a clearly named environment variable. Do not include the secret in the returned content.
- Preserve unrelated application behavior. Do not delete tests, weaken security checks, disable scanners, or change the security gate.
- Do not fabricate a successful fix. If a finding cannot be safely fixed from the provided information, omit that patch.
- Complete updated_content must be valid JSON string content, with newlines escaped as JSON requires.
'''
    payload = {"model": GEMINI_MODEL, "input": prompt}
    request = urllib.request.Request(
        GEMINI_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:1000]
        raise RuntimeError(f"Gemini API rejected the patch request (HTTP {exc.code}): {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"Gemini patch generation failed: {exc}") from exc

    model_output = _model_text(result)
    if not model_output:
        raise RuntimeError("Gemini returned no patch text. Check the configured model and API access.")
    patch_doc = _parse_json(model_output)

    allowed = set(source_files)
    staged = []
    seen = set()
    for patch in patch_doc["patches"]:
        if not isinstance(patch, dict):
            continue
        rel = _safe_relative_path(patch.get("file", ""))
        if rel not in allowed:
            raise RuntimeError(f"Gemini attempted to modify a file outside the Trivy finding scope: {rel}")
        if rel in seen:
            raise RuntimeError(f"Gemini returned duplicate patches for {rel}")
        seen.add(rel)
        updated = patch.get("updated_content")
        if not isinstance(updated, str) or not updated.strip():
            raise RuntimeError(f"Gemini returned empty updated content for {rel}")
        if updated == source_files[rel]:
            continue
        if Path(rel).suffix.lower() == ".py":
            try:
                compile(updated, rel, "exec")
            except SyntaxError as exc:
                raise RuntimeError(f"Gemini patch for {rel} failed Python syntax validation: {exc}") from exc
        staged.append((rel, updated))

    if not staged:
        raise RuntimeError("Gemini did not produce any applicable file changes. No files were modified.")

    # Write only after every proposed patch has passed validation.
    backups = {}
    written = []
    try:
        for rel, updated in staged:
            path = (root / rel).resolve()
            if root not in path.parents:
                raise RuntimeError(f"Refusing to write outside project directory: {rel}")
            backups[rel] = path.read_bytes()
            temp_path = path.with_name(path.name + ".ai-patch.tmp")
            temp_path.write_text(updated, encoding="utf-8", newline="")
            os.replace(temp_path, path)
            written.append(rel)
    except Exception:
        for rel, original in backups.items():
            path = (root / rel).resolve()
            path.write_bytes(original)
        raise
    return written
