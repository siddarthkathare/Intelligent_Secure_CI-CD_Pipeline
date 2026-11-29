from flask import Flask, render_template, request, jsonify

try:
    from dotenv import load_dotenv
    load_dotenv()  # Load local GEMINI_API_KEY from .env; never commit that file.
except ImportError:
    pass  # Environment variables supplied by Jenkins/host still work.

from ai_patch_engine import generate_and_apply_ai_patches
import json
import os
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
import urllib.error
import zipfile
import re
from datetime import datetime, timezone

app = Flask(__name__)

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
GEMINI_MODEL = "gemini-3.5-flash-lite"


# ---------------------------------------------------------
# SECURITY HELPERS
# ---------------------------------------------------------

def safe_extract_zip(zip_path, destination):
    """
    Safely extract ZIP files without allowing path traversal.
    """

    destination = os.path.abspath(destination)

    with zipfile.ZipFile(zip_path, "r") as archive:

        for member in archive.infolist():

            member_path = os.path.abspath(
                os.path.join(destination, member.filename)
            )

            if not member_path.startswith(destination + os.sep):
                raise ValueError(
                    "Unsafe ZIP file: path traversal detected."
                )

        archive.extractall(destination)


def redact_secrets(value):
    """
    Prevent obvious API keys from being sent to Gemini.
    """

    if isinstance(value, dict):
        return {
            key: redact_secrets(val)
            for key, val in value.items()
        }

    if isinstance(value, list):
        return [
            redact_secrets(item)
            for item in value
        ]

    if isinstance(value, str):

        patterns = [
            r"gsk_[A-Za-z0-9_-]+",
            r"AIza[A-Za-z0-9_-]+",
            r"sk-[A-Za-z0-9_-]+"
        ]

        for pattern in patterns:
            value = re.sub(
                pattern,
                "[REDACTED_SECRET]",
                value
            )

        return value

    return value


# ---------------------------------------------------------
# GITHUB
# ---------------------------------------------------------

def clone_github_repository(url, destination, github_token=None):
    parsed = urllib.parse.urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP/HTTPS GitHub URLs are supported.")

    if "github.com" not in parsed.netloc.lower():
        raise ValueError("Please provide a valid GitHub repository URL.")

    env = get_secure_git_env(github_token)
    result = subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            url,
            destination
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=180
    )

    if result.returncode != 0:
        err = sanitize_git_output(result.stderr, github_token)
        if "Authentication failed" in err or "403" in err:
            raise RuntimeError("Git clone failed: Authentication failed")
        elif "Repository not found" in err or "404" in err:
            raise RuntimeError("Git clone failed: Repository not found")
        else:
            raise RuntimeError(f"Git clone failed:\n{err[-1000:]}")


# ---------------------------------------------------------
# SOURCE CODE COLLECTION
# ---------------------------------------------------------

IGNORED_DIRECTORIES = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build"
}


def collect_source_code(project_directory):

    allowed_extensions = {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".java",
        ".go",
        ".php",
        ".cs",
        ".cpp",
        ".c",
        ".h",
        ".html",
        ".css",
        ".json",
        ".yml",
        ".yaml",
        ".xml",
        ".sql",
        ".sh",
        ".dockerfile"
    }

    source = {}

    for root, dirs, files in os.walk(project_directory):

        dirs[:] = [
            directory
            for directory in dirs
            if directory not in IGNORED_DIRECTORIES
        ]

        for filename in files:

            full_path = os.path.join(
                root,
                filename
            )

            extension = os.path.splitext(
                filename
            )[1].lower()

            if (
                extension not in allowed_extensions
                and filename.lower() != "dockerfile"
            ):
                continue

            try:

                if os.path.getsize(full_path) > 150_000:
                    continue

                with open(
                    full_path,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as file:

                    content = file.read()

                relative = os.path.relpath(
                    full_path,
                    project_directory
                )

                source[relative] = redact_secrets(
                    content
                )

            except Exception:
                continue

    # Prevent an enormous Gemini request
    combined_size = 0
    limited_source = {}

    for filename, content in source.items():

        if combined_size + len(content) > 100_000:
            break

        limited_source[filename] = content
        combined_size += len(content)

    return limited_source


# ---------------------------------------------------------
# TRIVY
# ---------------------------------------------------------

def run_trivy(project_directory):

    output_file = os.path.join(
        project_directory,
        "trivy-report.json"
    )

    # First try a locally installed Trivy.
    trivy_command = shutil.which("trivy")
    if not trivy_command:
        app_dir = os.path.dirname(os.path.abspath(__file__))
        for candidate in ["trivy.exe", "trivy"]:
            candidate_path = os.path.join(app_dir, candidate)
            if os.path.exists(candidate_path):
                trivy_command = candidate_path
                break
            if os.path.exists(candidate):
                trivy_command = os.path.abspath(candidate)
                break

    if trivy_command:

        command = [
            trivy_command,
            "fs",
            "--scanners",
            "vuln,secret",
            "--format",
            "json",
            "--output",
            output_file,
            project_directory
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600
        )

    else:

        # Fall back to Docker.
        docker_command = shutil.which("docker")

        if not docker_command:
            raise RuntimeError(
                "Trivy was not found and Docker is not available."
            )

        command = [
            docker_command,
            "run",
            "--rm",
            "-v",
            f"{os.path.abspath(project_directory)}:/src",
            "aquasec/trivy:0.74.0",
            "fs",
            "--scanners",
            "vuln,secret",
            "--format",
            "json",
            "--output",
            "/src/trivy-report.json",
            "/src"
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600
        )

    if result.returncode != 0:
        raise RuntimeError(
            "Trivy scan failed:\n" +
            result.stderr[-3000:]
        )

    if not os.path.exists(output_file):
        raise RuntimeError(
            "Trivy completed but did not create a report."
        )

    with open(
        output_file,
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


# ---------------------------------------------------------
# FINDING SUMMARY
# ---------------------------------------------------------

def summarize_trivy(report):

    high = 0
    critical = 0
    medium = 0
    low = 0
    secrets = 0

    for result in report.get("Results", []):

        for vulnerability in (
            result.get("Vulnerabilities", []) or []
        ):

            severity = vulnerability.get(
                "Severity",
                ""
            ).upper()

            if severity == "CRITICAL":
                critical += 1

            elif severity == "HIGH":
                high += 1

            elif severity == "MEDIUM":
                medium += 1

            elif severity == "LOW":
                low += 1

        for secret in (
            result.get("Secrets", []) or []
        ):

            secrets += 1

            severity = secret.get(
                "Severity",
                ""
            ).upper()

            if severity == "CRITICAL":
                critical += 1

            elif severity == "HIGH":
                high += 1

            elif severity == "MEDIUM":
                medium += 1

            elif severity == "LOW":
                low += 1

    return {
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "secrets": secrets
    }


def parse_ver(v_str):
    if not v_str:
        return (0, 0, 0)
    nums = re.findall(r'\d+', str(v_str))
    return tuple(int(n) for n in nums) if nums else (0, 0, 0)


def pick_highest_fixed_version(fixed_versions):
    valid = [v for v in fixed_versions if v and str(v).lower() not in ("fixed", "latest", "n/a", "none")]
    if not valid:
        return "latest"
    return max(valid, key=parse_ver)


SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def generate_fallback_findings(trivy_report, source_code):
    findings = []
    
    if isinstance(trivy_report, dict):
        # Group vulnerabilities by (target, pkg_name)
        grouped_vulns = {}

        for result in trivy_report.get("Results", []):
            target = result.get("Target", "project")
            
            for vuln in (result.get("Vulnerabilities", []) or []):
                pkg_name = vuln.get("PkgName", "package")
                key = (target, pkg_name)
                if key not in grouped_vulns:
                    grouped_vulns[key] = {
                        "target": target,
                        "pkg_name": pkg_name,
                        "installed_version": vuln.get("InstalledVersion", "unknown"),
                        "cves": [],
                        "severities": [],
                        "fixed_versions": [],
                        "descriptions": []
                    }
                
                cve_id = vuln.get("VulnerabilityID", "CVE-UNKNOWN")
                if cve_id not in grouped_vulns[key]["cves"]:
                    grouped_vulns[key]["cves"].append(cve_id)
                
                sev = vuln.get("Severity", "HIGH").upper()
                grouped_vulns[key]["severities"].append(sev)
                
                fix_v = vuln.get("FixedVersion")
                if fix_v:
                    grouped_vulns[key]["fixed_versions"].append(fix_v)
                
                desc = vuln.get("Title") or vuln.get("Description") or ""
                if desc and desc not in grouped_vulns[key]["descriptions"]:
                    grouped_vulns[key]["descriptions"].append(desc)

            # Handle secrets individually
            for secret in (result.get("Secrets", []) or []):
                sev = secret.get("Severity", "CRITICAL").upper()
                line = secret.get("StartLine", None)
                title = secret.get("Title", "Exposed Secret/Credential")
                
                findings.append({
                    "vulnerability": f"Hardcoded Secret: {title}",
                    "cve": "N/A",
                    "package_file": f"{target}" + (f" (line {line})" if line else ""),
                    "file": target,
                    "line": line,
                    "current_version": "[REDACTED SECRET]",
                    "severity": sev,
                    "why_it_matters": f"A hardcoded credential ({title}) was detected in source code. If committed, an attacker can extract it.",
                    "secure_version": "Use environment variables or a key vault",
                    "recommended_fix": f"Remove the credential from {target}, revoke/rotate the key, and read it via environment variables (e.g., os.environ.get(...)).",
                    
                    # Legacy fields
                    "issue": f"Hardcoded Secret: {title}",
                    "explanation": f"A hardcoded credential ({title}) was detected in source code.",
                    "vulnerable_code": "[REDACTED SECRET]",
                    "secure_code": "SECRET_KEY = os.environ.get('SECRET_KEY')",
                    "why_fix_works": "Reading credentials from environment variables prevents secrets from being leaked in version control.",
                    "developer_action": f"Remove the credential from {target}, revoke/rotate the key, and read it via environment variables."
                })

        # Process grouped package vulnerabilities
        for (target, pkg_name), data in grouped_vulns.items():
            highest_sev = max(data["severities"], key=lambda s: SEVERITY_RANK.get(s, 0))
            highest_fixed = pick_highest_fixed_version(data["fixed_versions"])
            cve_str = ", ".join(data["cves"])
            desc_str = " ".join(data["descriptions"][:2])
            
            findings.append({
                "vulnerability": f"Vulnerable Dependency: {pkg_name}",
                "cve": cve_str,
                "package_file": f"{target} ({pkg_name})",
                "file": target,
                "line": None,
                "current_version": data["installed_version"],
                "severity": highest_sev,
                "why_it_matters": f"{pkg_name} version {data['installed_version']} contains {len(data['cves'])} vulnerability/vulnerabilities ({cve_str}). {desc_str}".strip(),
                "secure_version": f"{pkg_name} >= {highest_fixed}",
                "recommended_fix": f"Update {pkg_name} in {target} to version {highest_fixed} or higher.",
                
                # Legacy fields
                "issue": f"Vulnerable Dependency: {pkg_name} ({cve_str})",
                "explanation": f"{pkg_name} version {data['installed_version']} contains {len(data['cves'])} vulnerability/vulnerabilities ({cve_str}). {desc_str}".strip(),
                "vulnerable_code": f"{pkg_name}=={data['installed_version']}",
                "secure_code": f"{pkg_name}>={highest_fixed}",
                "why_fix_works": f"Upgrading {pkg_name} to version {highest_fixed} addresses all detected CVEs ({cve_str}).",
                "developer_action": f"Update {pkg_name} in {target} to version {highest_fixed} or higher."
            })

        return {"findings": findings}

    return {"findings": findings}


# ---------------------------------------------------------
# GEMINI
# ---------------------------------------------------------

def analyze_with_gemini(trivy_report, source_code):

    api_key = os.environ.get(
        "GEMINI_API_KEY"
    )

    if not api_key:
        return generate_fallback_findings(trivy_report, source_code)

    safe_report = redact_secrets(
        trivy_report
    )

    safe_source = redact_secrets(
        source_code
    )

    prompt = f"""
You are an expert DevSecOps security assistant.

Analyze this application's Trivy security report and source code.

TRIVY REPORT:
{json.dumps(safe_report, indent=2)}

SOURCE CODE:
{json.dumps(safe_source, indent=2)}

RULES:
1. Base findings ONLY on the actual Trivy report and source code. Do NOT invent vulnerabilities, CVEs, or line numbers.
2. Group duplicate CVEs or vulnerabilities affecting the same dependency package into a SINGLE finding entry.
3. Provide ONE consolidated secure version recommendation for each affected dependency that addresses all its CVEs.
4. Return ONLY valid JSON with this exact structure:

{{
  "findings": [
    {{
      "vulnerability": "Vulnerable Dependency: requests",
      "cve": "CVE-2018-18074, CVE-2023-32681, CVE-2024-35195, CVE-2024-47081, CVE-2026-25645",
      "package_file": "requirements.txt (requests)",
      "file": "requirements.txt",
      "current_version": "2.19.1",
      "severity": "HIGH",
      "why_it_matters": "Explanation of vulnerability risk",
      "secure_version": "requests >= 2.33.0",
      "recommended_fix": "Update requirements.txt to requests>=2.33.0",
      "issue": "Vulnerable Dependency: requests",
      "explanation": "Explanation of vulnerability risk",
      "vulnerable_code": "requests==2.19.1",
      "secure_code": "requests>=2.33.0",
      "why_fix_works": "Upgrading patches all detected CVEs",
      "developer_action": "Update requirements.txt to requests>=2.33.0"
    }}
  ]
}}
"""

    payload = {
        "model": GEMINI_MODEL,
        "input": prompt
    }

    request = urllib.request.Request(
        GEMINI_URL,
        data=json.dumps(
            payload
        ).encode("utf-8"),
        headers={
            "x-goog-api-key": api_key,
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=120
        ) as response:

            result = json.loads(
                response.read().decode(
                    "utf-8"
                )
            )

    except Exception as error:
        return generate_fallback_findings(trivy_report, source_code)

    text = ""

    for step in result.get(
        "steps",
        []
    ):

        if step.get(
            "type"
        ) == "model_output":

            for content in step.get(
                "content",
                []
            ):

                if content.get(
                    "type"
                ) == "text":

                    text = content.get(
                        "text",
                        ""
                    )

    if not text:
        return generate_fallback_findings(trivy_report, source_code)

    text = text.strip()

    if text.startswith("```"):

        lines = text.splitlines()

        if lines:
            lines = lines[1:]

        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]

        text = "\n".join(lines)

    try:
        return json.loads(text)

    except json.JSONDecodeError:

        return generate_fallback_findings(trivy_report, source_code)


# ---------------------------------------------------------
# ROUTES
# ---------------------------------------------------------

@app.route("/")
def dashboard():

    findings = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "secrets": 0
    }

    return render_template(
        "index.html",
        findings=findings,
        blocked=False,
        gate_status="PASSED",
        deployment="ALLOWED"
    )


@app.route(
    "/api/analyze/github",
    methods=["POST"]
)
def analyze_github():

    data = request.get_json(
        silent=True
    ) or {}

    url = data.get(
        "url",
        ""
    ).strip()

    if not url:
        return jsonify({
            "error": "GitHub URL is required."
        }), 400

    return analyze_project(
        source_type="github",
        source=url
    )


@app.route(
    "/api/analyze/upload",
    methods=["POST"]
)
def analyze_upload():

    uploaded_file = request.files.get(
        "project"
    )

    if not uploaded_file:
        return jsonify({
            "error": "Please upload a ZIP file."
        }), 400

    if not uploaded_file.filename.lower().endswith(
        ".zip"
    ):
        return jsonify({
            "error": "Only ZIP files are supported."
        }), 400

    temporary_zip = tempfile.NamedTemporaryFile(
        delete=False,
        suffix=".zip"
    )

    temporary_zip.close()

    uploaded_file.save(
        temporary_zip.name
    )

    try:

        result = analyze_project(
            source_type="zip",
            source=temporary_zip.name
        )

        return result

    finally:

        try:
            os.unlink(
                temporary_zip.name
            )
        except Exception:
            pass


# ---------------------------------------------------------
# MAIN ANALYSIS
# ---------------------------------------------------------

def analyze_project(
    source_type,
    source
):

    workspace = tempfile.mkdtemp(
        prefix="security-analysis-"
    )

    try:

        project_directory = os.path.join(
            workspace,
            "project"
        )

        os.makedirs(
            project_directory
        )

        # -----------------------------
        # Prepare project
        # -----------------------------

        if source_type == "github":

            clone_github_repository(
                source,
                project_directory
            )

        else:

            safe_extract_zip(
                source,
                project_directory
            )

        # -----------------------------
        # Trivy
        # -----------------------------

        trivy_report = run_trivy(
            project_directory
        )

        findings = summarize_trivy(
            trivy_report
        )

        # -----------------------------
        # Source code
        # -----------------------------

        source_code = collect_source_code(
            project_directory
        )

        # -----------------------------
        # Gemini
        # -----------------------------

        ai_report = analyze_with_gemini(
            trivy_report,
            source_code
        )

        blocked = (
            findings["critical"] > 0
            or findings["high"] > 0
        )

        gate_status = "FAILED" if blocked else "PASSED"
        deployment = "BLOCKED" if blocked else "ALLOWED"

        return jsonify({
            "success": True,
            "source": source_type,
            "findings": findings,
            "blocked": blocked,
            "gate_status": gate_status,
            "deployment": deployment,
            "ai_report": ai_report
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500

    finally:

        shutil.rmtree(
            workspace,
            ignore_errors=True
        )


# ---------------------------------------------------------
# AUTOMATED REMEDIATION & UPDATE ENGINE
# ---------------------------------------------------------

def apply_security_remediations(project_directory, ai_report, trivy_report):
    modified_files = set()
    
    findings_list = ai_report.get("findings", []) if isinstance(ai_report, dict) else []

    # 1. Remediate Dependency Files (e.g. requirements.txt)
    req_file = os.path.join(project_directory, "requirements.txt")
    if os.path.exists(req_file):
        try:
            with open(req_file, "r", encoding="utf-8") as f:
                req_content = f.read()

            new_lines = []
            updated = False
            for line in req_content.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    new_lines.append(line)
                    continue

                pkg_match = re.match(r'^([a-zA-Z0-9_\-\.]+)', stripped)
                if pkg_match:
                    pkg_name = pkg_match.group(1).lower()
                    matched_finding = None
                    for finding in findings_list:
                        f_pkg = (finding.get("package_file", "") or finding.get("vulnerability", "") or finding.get("issue", "")).lower()
                        if pkg_name in f_pkg:
                            matched_finding = finding
                            break
                    
                    if matched_finding:
                        sec_ver = matched_finding.get("secure_version") or matched_finding.get("secure_code") or ""
                        v_match = re.search(r'([0-9]+\.[0-9]+(?:\.[0-9]+)?)', str(sec_ver))
                        if v_match:
                            target_version = v_match.group(1)
                            new_lines.append(f"{pkg_match.group(1)}>={target_version}")
                            updated = True
                            continue
                new_lines.append(line)

            if updated:
                with open(req_file, "w", encoding="utf-8") as f:
                    f.write("\n".join(new_lines) + "\n")
                modified_files.add("requirements.txt")

        except Exception as err:
            print(f"Error updating requirements.txt: {err}")

    # 2. Remediate Source Code Files based on AI findings & pattern matching
    for root, _, files in os.walk(project_directory):
        if any(ignored in root for ignored in IGNORED_DIRECTORIES):
            continue

        for file_name in files:
            ext = os.path.splitext(file_name)[1].lower()
            if ext not in {".py", ".js", ".html", ".dockerfile"} and file_name.lower() != "dockerfile":
                continue

            full_path = os.path.join(root, file_name)
            rel_path = os.path.relpath(full_path, project_directory)

            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                original_content = content
                file_modified = False

                # AI Finding direct string replacement if available
                for finding in findings_list:
                    f_file = finding.get("file", "")
                    if f_file and (rel_path in f_file or os.path.basename(rel_path) == os.path.basename(f_file)):
                        vuln_code = finding.get("vulnerable_code", "")
                        sec_code = finding.get("secure_code", "")
                        if vuln_code and sec_code and vuln_code in content:
                            content = content.replace(vuln_code, sec_code)
                            file_modified = True

                # Rule-based DevSecOps pattern fixes for standard Python code vulnerabilities
                if ext == ".py":
                    # Fix 1: Hardcoded Secrets
                    secret_pattern = r'(API_KEY\s*=\s*)(["\'])sk_test_[A-Za-z0-9_-]+(["\'])'
                    if re.search(secret_pattern, content):
                        content = re.sub(secret_pattern, r'API_KEY = os.environ.get("STRIPE_API_KEY", "REDACTED_SECRET")', content)
                        file_modified = True

                    # Fix 2: SQL Injection
                    sql_pattern = r'query\s*=\s*["\']SELECT\s+.*?\s+WHERE\s+(\w+)\s*=\s*[\'"]+\s*\+\s*(\w+)'
                    if re.search(sql_pattern, content):
                        content = re.sub(sql_pattern, r'query = "SELECT * FROM users WHERE \1 = ?"\n    # Use parameterized query: cursor.execute(query, (\2,))', content)
                        file_modified = True

                    # Fix 3: Command Injection
                    cmd_pattern = r'os\.system\(["\']ping\s+-c\s+1\s+["\']\s*\+\s*(\w+)\)'
                    if re.search(cmd_pattern, content):
                        if "import subprocess" not in content:
                            content = "import subprocess\n" + content
                        content = re.sub(cmd_pattern, r'subprocess.run(["ping", "-c", "1", \1], check=True)', content)
                        file_modified = True

                    # Fix 4: Insecure Deserialization (pickle)
                    pickle_pattern = r'pickle\.loads\((\w+)\)'
                    if re.search(pickle_pattern, content):
                        if "import json" not in content:
                            content = "import json\n" + content
                        content = re.sub(pickle_pattern, r'json.loads(\1.decode("utf-8") if isinstance(\1, bytes) else \1)', content)
                        file_modified = True

                    # Fix 5: Eval Code Execution
                    eval_pattern = r'eval\((\w+)\)'
                    if re.search(eval_pattern, content):
                        if "import ast" not in content:
                            content = "import ast\n" + content
                        content = re.sub(eval_pattern, r'ast.literal_eval(\1)', content)
                        file_modified = True

                    # Fix 6: MD5 Weak Hashing
                    md5_pattern = r'hashlib\.md5\((\w+)\.encode\(\)\)\.hexdigest\(\)'
                    if re.search(md5_pattern, content):
                        content = re.sub(md5_pattern, r'hashlib.sha256(\1.encode()).hexdigest()', content)
                        file_modified = True

                if file_modified and content != original_content:
                    # Never write AI/rule-generated Python that does not compile.
                    # This prevents malformed quote escaping from reaching the test/push stages.
                    if ext == ".py":
                        try:
                            compile(content, full_path, "exec")
                        except SyntaxError as syntax_error:
                            print(
                                f"Skipping invalid AI remediation for {rel_path}: "
                                f"{syntax_error}"
                            )
                            continue

                    with open(full_path, "w", encoding="utf-8") as f:
                        f.write(content)
                    modified_files.add(rel_path)

            except Exception as err:
                print(f"Error modifying file {rel_path}: {err}")

    return sorted(list(modified_files))


def run_project_tests(project_directory):
    for root, _, files in os.walk(project_directory):
        if any(ignored in root for ignored in IGNORED_DIRECTORIES):
            continue
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(root, f)
                res = subprocess.run(["python", "-m", "py_compile", p], capture_output=True, text=True)
                if res.returncode != 0:
                    return False, f"Python syntax compilation error in {f}:\n{res.stderr}"

    test_files = [f for root, _, files in os.walk(project_directory) for f in files if f.startswith("test") and f.endswith(".py")]
    if test_files:
        res = subprocess.run(["python", "-m", "unittest", "discover", "-s", project_directory], capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            return False, f"Unit tests failed:\n{res.stderr or res.stdout}"

    return True, "All build & syntax checks passed successfully."

# ---------------------------------------------------------
# GENERIC GIT / GITHUB REMEDIATION HELPER ENGINE
# ---------------------------------------------------------

import base64
import time

def get_secure_git_env(github_token=None):
    """
    Constructs Git environment variables with non-interactive prompts (GIT_TERMINAL_PROMPT=0, GCM_INTERACTIVE=never)
    and optional HTTP Basic Authorization header if PAT is supplied.
    """
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["GIT_ASKPASS"] = ""
    env["SSH_ASKPASS"] = ""

    if github_token:
        auth_bytes = f"x-access-token:{github_token}".encode("utf-8")
        b64_auth = base64.b64encode(auth_bytes).decode("utf-8")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: basic {b64_auth}"
    return env


def sanitize_git_output(text, github_token=None):
    """
    Removes PAT, credentials, and sensitive headers from all git output and error text.
    """
    if not text:
        return ""
    if github_token:
        text = text.replace(github_token, "[REDACTED_TOKEN]")
    text = re.sub(r'x-access-token:[A-Za-z0-9_]+@', 'x-access-token:[REDACTED_TOKEN]@', text)
    text = re.sub(r'Authorization: basic [A-Za-z0-9+/=]+', 'Authorization: basic [REDACTED]', text)
    text = re.sub(r'ghp_[A-Za-z0-9_]+', '[REDACTED_TOKEN]', text)
    text = re.sub(r'github_pat_[A-Za-z0-9_]+', '[REDACTED_TOKEN]', text)
    return text.strip()


def validate_and_authenticate_repo(url, github_token=None):
    """
    Validates URL format and verifies repository reachability & authentication using git ls-remote.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP/HTTPS GitHub URLs are supported.")

    if "github.com" not in parsed.netloc.lower():
        raise ValueError("Please provide a valid GitHub repository URL.")

    env = get_secure_git_env(github_token)
    res = subprocess.run(["git", "ls-remote", "--heads", url], capture_output=True, text=True, env=env, timeout=30)
    
    if res.returncode != 0:
        err = sanitize_git_output(res.stderr, github_token)
        if "Authentication failed" in err or "Could not read Username" in err or "403" in err or "401" in err or "interactivity has been disabled" in err:
            raise RuntimeError("Git fetch failed: Authentication failed")
        elif "Repository not found" in err or "404" in err:
            raise RuntimeError("Git fetch failed: Repository not found")
        elif "Could not resolve host" in err or "network" in err.lower():
            raise RuntimeError("Git fetch failed: Remote repository unavailable")
        else:
            msg = err.splitlines()[0] if err else "Local repository state is invalid"
            raise RuntimeError(f"Git fetch failed: {msg}")

    return True


def detect_default_branch(repo_dir, github_token=None):
    """
    Dynamically detects the default branch (e.g. main, master, dev) of the cloned repository.
    """
    env = get_secure_git_env(github_token)

    # 1. symbolic-ref refs/remotes/origin/HEAD
    res = subprocess.run(["git", "-C", repo_dir, "symbolic-ref", "refs/remotes/origin/HEAD"], capture_output=True, text=True, env=env)
    if res.returncode == 0 and res.stdout.strip():
        branch = res.stdout.strip().replace("refs/remotes/origin/", "")
        if branch:
            return branch

    # 2. rev-parse --abbrev-ref HEAD
    res = subprocess.run(["git", "-C", repo_dir, "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, env=env)
    if res.returncode == 0 and res.stdout.strip() and res.stdout.strip() != "HEAD":
        return res.stdout.strip()

    # 3. remote show origin
    res = subprocess.run(["git", "-C", repo_dir, "remote", "show", "origin"], capture_output=True, text=True, env=env)
    if res.returncode == 0 and "HEAD branch:" in res.stdout:
        for line in res.stdout.splitlines():
            if "HEAD branch:" in line:
                branch = line.split("HEAD branch:")[1].strip()
                if branch and branch != "(unknown)":
                    return branch

    # 4. Check available branches
    res = subprocess.run(["git", "-C", repo_dir, "branch", "-a"], capture_output=True, text=True, env=env)
    if res.returncode == 0:
        branches = res.stdout.lower()
        if "main" in branches:
            return "main"
        if "master" in branches:
            return "master"

    return "main"


def prepare_repository_workspace(url, target_dir, github_token=None):
    """
    Handles first-time repository clone or updating existing local repository.
    Configures committer identity securely without writing auth tokens to .git/config.
    """
    env = get_secure_git_env(github_token)

    if os.path.exists(os.path.join(target_dir, ".git")):
        # Repo already exists locally: update origin URL & fetch
        subprocess.run(["git", "-C", target_dir, "remote", "set-url", "origin", url], capture_output=True, env=env)
        fetch_res = subprocess.run(["git", "-C", target_dir, "fetch", "origin"], capture_output=True, text=True, env=env, timeout=120)
        if fetch_res.returncode != 0:
            err = sanitize_git_output(fetch_res.stderr, github_token)
            raise RuntimeError(f"Git fetch failed: {err}")
    else:
        # First-time clone
        if os.path.exists(target_dir):
            shutil.rmtree(target_dir, ignore_errors=True)
        clone_res = subprocess.run(["git", "clone", url, target_dir], capture_output=True, text=True, env=env, timeout=180)
        if clone_res.returncode != 0:
            err = sanitize_git_output(clone_res.stderr, github_token)
            if "Authentication failed" in err or "403" in err:
                raise RuntimeError("Git clone failed: Authentication failed")
            elif "Repository not found" in err or "404" in err:
                raise RuntimeError("Git clone failed: Repository not found")
            else:
                raise RuntimeError(f"Git clone failed: {err}")

    # Configure committer identity
    subprocess.run(["git", "-C", target_dir, "config", "user.name", "DevSecOps Bot"], capture_output=True)
    subprocess.run(["git", "-C", target_dir, "config", "user.email", "devsecops-bot@pipeline.local"], capture_output=True)

    default_branch = detect_default_branch(target_dir, github_token)
    subprocess.run(["git", "-C", target_dir, "checkout", default_branch], capture_output=True, env=env)

    return default_branch


# ---------------------------------------------------------
# SECRET DETECTION & FILE SAFETY ENGINE
# ---------------------------------------------------------

BLACK_LISTED_FILE_PATTERNS = [
    r'^\.env$',
    r'^\.env\.',
    r'credentials',
    r'id_rsa',
    r'id_ed25519',
    r'private.*key',
    r'__pycache__',
    r'\.pyc$',
    r'\.pyo$',
    r'\.pyd$',
    r'\.tmp$',
    r'trivy-report\.json',
    r'ai-security-report\.json'
]

SECRET_PATTERNS = [
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', 'RSA/SSH Private Key'),
    (r'(?i)AKIA[0-9A-Z]{16}', 'AWS Access Key ID'),
    (r'(?i)aws_secret_access_key\s*=\s*["\']?[A-Za-z0-9/+=]{40}', 'AWS Secret Access Key'),
    (r'ghp_[A-Za-z0-9]{36}', 'GitHub Personal Access Token'),
    (r'github_pat_[A-Za-z0-9_]{82}', 'GitHub Fine-Grained Personal Access Token'),
    (r'sk_live_[0-9a-zA-Z]{24,}', 'Stripe Live Secret Key'),
    (r'sk_test_[0-9a-zA-Z]{24,}', 'Stripe Test Secret Key'),
    (r'AIza[0-9A-Za-z-_]{35}', 'Google API Key')
]

def scan_file_for_secrets(file_path):
    """
    Scans a single file for hardcoded secret patterns. Returns (has_secret, secret_type).
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        for pattern, secret_type in SECRET_PATTERNS:
            if re.search(pattern, content):
                return True, secret_type
    except Exception:
        pass

    return False, None


def verify_file_safety(rel_path):
    """
    Checks if a relative file path matches any blacklisted unwanted file or secret file pattern.
    """
    norm_path = rel_path.replace("\\", "/").lower()
    base_name = os.path.basename(norm_path)

    for pattern in BLACK_LISTED_FILE_PATTERNS:
        if re.search(pattern, norm_path) or re.search(pattern, base_name):
            return False, f"File matches blacklisted pattern '{pattern}'"

    return True, None


def create_commit_and_push(target_dir, default_branch, modified_files, github_token=None):
    """
    Creates a security-fix branch, checks file safety, scans staged files for secrets,
    commits ONLY the intended files (NEVER git add .), pushes to GitHub, and verifies remote commit & branch.
    """
    env = get_secure_git_env(github_token)

    if not github_token:
        raise RuntimeError("Git push failed: A GitHub Personal Access Token (PAT) with write access is required to push changes to GitHub. Please enter your PAT in the input field.")

    # 1. Verify modified files for blacklisted patterns and secrets BEFORE staging
    safe_modified_files = []
    for rel_path in modified_files:
        full_path = os.path.join(target_dir, rel_path)

        is_safe, reason = verify_file_safety(rel_path)
        if not is_safe:
            raise RuntimeError(f"Security check failed: Refusing to stage file '{rel_path}' ({reason}).")

        has_secret, secret_type = scan_file_for_secrets(full_path)
        if has_secret:
            raise RuntimeError(f"Secret detected in file '{rel_path}' ({secret_type}). Automated push blocked for security. Please remove the secret and rotate your credentials.")

        safe_modified_files.append(rel_path)

    if not safe_modified_files:
        raise RuntimeError("No clean files available to commit after file safety checks.")

    # 2. Ensure .gitignore has safe entries (preserving existing entries & .env.example)
    gitignore_path = os.path.join(target_dir, ".gitignore")
    safe_entries = [".env", ".env.local", "__pycache__/", "*.pyc", "trivy-report.json"]
    try:
        existing_ignore = ""
        if os.path.exists(gitignore_path):
            with open(gitignore_path, "r", encoding="utf-8") as f:
                existing_ignore = f.read()

        to_add = [entry for entry in safe_entries if entry not in existing_ignore]
        if to_add:
            with open(gitignore_path, "a", encoding="utf-8") as f:
                f.write("\n# DevSecOps Automated Safe Ignores\n" + "\n".join(to_add) + "\n")
    except Exception as err:
        print(f"Warning updating .gitignore: {err}")

    # 3. Checkout security fix branch
    branch_name = f"fix/security-remediation-{int(time.time())}"
    checkout_res = subprocess.run(["git", "-C", target_dir, "checkout", "-b", branch_name], capture_output=True, text=True, env=env)
    if checkout_res.returncode != 0:
        err = sanitize_git_output(checkout_res.stderr, github_token)
        raise RuntimeError(f"Could not create an isolated remediation branch; refusing to commit to the default branch: {err}")

    # 4. Stage ONLY the specific safe modified files (NEVER use git add .)
    for file_path in safe_modified_files:
        add_res = subprocess.run(["git", "-C", target_dir, "add", file_path], capture_output=True, text=True, env=env)
        if add_res.returncode != 0:
            err = sanitize_git_output(add_res.stderr, github_token)
            raise RuntimeError(f"Git add failed for file '{file_path}': {err}")

    # Inspect git status --short to verify staged files
    status_res = subprocess.run(["git", "-C", target_dir, "status", "--short"], capture_output=True, text=True, env=env)
    staged_output = status_res.stdout

    for line in staged_output.splitlines():
        staged_file = line.strip().split()[-1]
        is_safe, reason = verify_file_safety(staged_file)
        if not is_safe:
            subprocess.run(["git", "-C", target_dir, "reset", "HEAD", staged_file], capture_output=True, env=env)
            raise RuntimeError(f"Safety check blocked staging of unwanted file '{staged_file}' ({reason}).")

    # 5. Commit
    commit_res = subprocess.run(
        ["git", "-C", target_dir, "commit", "-m", "fix(security): automated DevSecOps vulnerability remediation"],
        capture_output=True, text=True, env=env
    )
    if commit_res.returncode != 0 and "nothing to commit" not in commit_res.stdout:
        err = sanitize_git_output(commit_res.stderr, github_token)
        raise RuntimeError(f"Git commit failed: {err}")

    # Get local commit SHA
    rev_res = subprocess.run(["git", "-C", target_dir, "rev-parse", "HEAD"], capture_output=True, text=True, env=env)
    commit_sha = rev_res.stdout.strip() if rev_res.returncode == 0 else "N/A"

    # 6. Push to remote using env auth (clean URL and clean config)
    push_cmd = ["git", "-C", target_dir, "push", "-u", "origin", branch_name]
    push_res = subprocess.run(push_cmd, capture_output=True, text=True, env=env, timeout=120)

    if push_res.returncode != 0:
        err = sanitize_git_output(push_res.stderr, github_token)
        if "Permission to" in err and "denied" in err:
            raise RuntimeError("Git push failed: Permission denied. Provided GitHub Token lacks write access to this repository.")
        elif "Authentication failed" in err or "could not read Username" in err or "user interactivity has been disabled" in err or "403" in err or "401" in err:
            raise RuntimeError("Git push failed: Authentication failed. Please check your GitHub Personal Access Token has 'repo' / 'contents: write' scope.")
        elif "protected" in err.lower():
            raise RuntimeError(f"Git push failed: Branch '{branch_name}' is protected on GitHub. Check branch protection rules.")
        else:
            msg = err.splitlines()[0] if err else "Remote push failed."
            raise RuntimeError(f"Git push failed: {msg}")

    # 7. Verify remote push and committed files
    verify_res = subprocess.run(
        ["git", "-C", target_dir, "ls-remote", "--heads", "origin", branch_name],
        capture_output=True, text=True, env=env, timeout=30
    )
    if verify_res.returncode != 0 or branch_name not in verify_res.stdout:
        raise RuntimeError(f"Git push verification failed: Remote ref '{branch_name}' was not found after push.")

    # Verify committed files list
    show_res = subprocess.run(["git", "-C", target_dir, "show", "--name-only", "--oneline", commit_sha], capture_output=True, text=True, env=env)
    committed_files = [line.strip() for line in show_res.stdout.splitlines()[1:] if line.strip()]

    return branch_name, commit_sha, committed_files


@app.route(
    "/api/update/github",
    methods=["POST"]
)
def update_github():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    github_token = data.get("github_token", "").strip() or os.environ.get("GITHUB_TOKEN", "").strip() or os.environ.get("GH_TOKEN", "").strip()

    if not url:
        return jsonify({
            "success": False,
            "error": "GitHub URL is required."
        }), 400

    workspace = tempfile.mkdtemp(prefix="security-update-")

    try:
        # Step 1: Validate repository & authentication
        validate_and_authenticate_repo(url, github_token)

        project_directory = os.path.join(workspace, "project")

        # Step 2: Prepare workspace & detect default branch
        default_branch = prepare_repository_workspace(url, project_directory, github_token)

        # Step 3: Initial Security Analysis on cloned repo
        trivy_report = run_trivy(project_directory)
        source_code = collect_source_code(project_directory)
        ai_report = analyze_with_gemini(trivy_report, source_code)

        # Step 4: Automatically modify affected files
        modified_files = generate_and_apply_ai_patches(project_directory, trivy_report)

        if not modified_files:
            return jsonify({
                "success": True,
                "message": "No syntax-valid remediation changes were produced. No commit or push was attempted; review the findings and generated fixes.",
                "modified_files": [],
                "tests_passed": False,
                "scan_passed": False,
                "pushed": False,
                "branch": default_branch,
                "commit_sha": "N/A"
            })

        # Step 5: Run tests / build verification
        tests_passed, test_output = run_project_tests(project_directory)
        if not tests_passed:
            raise RuntimeError(f"Project tests/build failed after applying fixes:\n{test_output}")

        # Step 6: Post-remediation Trivy scan ON THE MODIFIED LOCAL WORKSPACE
        # (DO NOT clone main again - scan exact modified local directory!)
        new_trivy_report = run_trivy(project_directory)
        new_summary = summarize_trivy(new_trivy_report)

        # Policy Check: If CRITICAL > 0 or HIGH > 0 remain: rollback, DO NOT commit or push!
        if new_summary["critical"] > 0 or new_summary["high"] > 0:
            raise RuntimeError(f"Security rescan failed: {new_summary['critical']} CRITICAL and {new_summary['high']} HIGH vulnerabilities remain after remediation. Rollback executed; changes were not pushed.")

        # Step 7: Selective Git Add, Secret Scanning, Commit, Push, and Verification
        branch_name, commit_sha, committed_files = create_commit_and_push(
            project_directory, default_branch, modified_files, github_token
        )

        scan_timestamp = datetime.now(timezone.utc).isoformat()

        post_fix_summary = {
            "repository_url": url,
            "remediation_branch": branch_name,
            "commit_sha": commit_sha,
            "scan_timestamp": scan_timestamp,
            "counts": new_summary
        }

        return jsonify({
            "success": True,
            "message": "Project updated and pushed successfully!",
            "modified_files": committed_files,
            "commit_sha": commit_sha,
            "branch": branch_name,
            "default_branch": default_branch,
            "tests_passed": True,
            "scan_passed": True,
            "pushed": True,
            "summary": new_summary,
            "post_fix_summary": post_fix_summary
        })

    except Exception as error:
        err_str = sanitize_git_output(str(error), github_token)
        return jsonify({
            "success": False,
            "error": err_str
        }), 500

    finally:
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )