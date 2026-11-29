pipeline {
    agent any

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('SonarQube Scan') {
            steps {
                echo 'Starting SonarQube analysis'
                script {
                    def scannerHome = tool name: 'SonarQube Scanner',
                        type: 'hudson.plugins.sonar.SonarRunnerInstallation'
                    withSonarQubeEnv('SonarQube') {
                        sh """
                            ${scannerHome}/bin/sonar-scanner \\
                              -Dsonar.projectKey=security-test \\
                              -Dsonar.projectName=Security-Test \\
                              -Dsonar.sources=.
                        """
                    }
                }
            }
        }

        stage('Initial Trivy Scan') {
            steps {
                sh '''
                    /var/jenkins_home/tools/trivy/trivy fs \\
                      --scanners vuln,secret \\
                      --format json \\
                      --output trivy-report.json \\
                      .
                '''
            }
        }

        stage('Gemini AI Analysis and File Remediation') {
            steps {
                withCredentials([string(credentialsId: 'gemini-api-key', variable: 'GEMINI_API_KEY')]) {
                    sh '''
                        python3 ai_security_analyzer.py
                        python3 remediate.py --project . --report trivy-report.json
                    '''
                }
            }
        }

        stage('Post-Remediation Trivy Scan') {
            steps {
                sh '''
                    /var/jenkins_home/tools/trivy/trivy fs \\
                      --scanners vuln,secret \\
                      --format json \\
                      --output trivy-report-post.json \\
                      .
                '''
            }
        }

        stage('Security Gate') {
            steps {
                sh '''
                    python3 - <<'PY'
import json
import sys

with open("trivy-report-post.json", "r", encoding="utf-8") as f:
    report = json.load(f)

counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
secrets = 0
for result in report.get("Results", []):
    for finding in (result.get("Vulnerabilities", []) or []) + (result.get("Secrets", []) or []):
        severity = str(finding.get("Severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
        if "Title" in finding and "RuleID" in finding:
            secrets += 1

print("========== POST-REMEDIATION SECURITY GATE ==========")
for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
    print(f"{severity}: {counts[severity]}")
print(f"Secrets detected: {secrets}")
if counts["CRITICAL"] or counts["HIGH"]:
    print("Security Gate: FAILED - deployment blocked")
    sys.exit(1)
print("Security Gate: PASSED")
PY
                '''
            }
        }
    }
}
