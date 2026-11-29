"""Command-line entry point for Gemini remediation in Jenkins/local CI."""
import argparse
import json
import os
import sys
from pathlib import Path

from ai_patch_engine import generate_and_apply_ai_patches


def main():
    parser = argparse.ArgumentParser(description="Apply validated Gemini patches for Trivy findings")
    parser.add_argument("--project", default=".", help="Project root directory")
    parser.add_argument("--report", default="trivy-report.json", help="Trivy JSON report path")
    args = parser.parse_args()
    report_path = Path(args.report).resolve()
    if not report_path.is_file():
        raise SystemExit(f"Trivy report not found: {report_path}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    modified = generate_and_apply_ai_patches(str(Path(args.project).resolve()), report)
    if not modified:
        print("No Trivy findings required file changes.")
        return 0
    print("Gemini-generated patches applied to:")
    for name in modified:
        print(f" - {name}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"AI remediation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
