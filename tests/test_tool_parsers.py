import json
import os
from unittest.mock import patch, MagicMock
from scanner.tools.trivy import run_trivy
from scanner.tools.gitleaks import run_gitleaks
from scanner.tools.semgrep import run_semgrep


def test_run_trivy_success():
    mock_trivy_output = {
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-1234",
                        "PkgName": "openssl",
                        "Severity": "CRITICAL",
                        "Title": "Buffer overflow",
                        "FixedVersion": "3.0.8",
                    },
                    {
                        "VulnerabilityID": "CVE-2023-5678",
                        "PkgName": "curl",
                        "Severity": "HIGH",
                        "Title": "Heap overflow",
                        "FixedVersion": "7.88.1",
                    },
                    {
                        "VulnerabilityID": "CVE-2023-9999",
                        "PkgName": "zlib",
                        "Severity": "MEDIUM",
                        "Title": "Memory leak",
                        "FixedVersion": "N/A",
                    },
                ]
            }
        ]
    }

    mock_completed_proc = MagicMock()
    mock_completed_proc.returncode = 0
    mock_completed_proc.stdout = json.dumps(mock_trivy_output)

    with patch("subprocess.run", return_value=mock_completed_proc):
        result = run_trivy("nginx:latest")

    assert "summary" in result
    assert result["summary"]["critical"] == 1
    assert result["summary"]["high"] == 1
    assert result["summary"]["medium"] == 1
    assert result["summary"]["total"] == 3
    assert len(result["vulnerabilities"]) == 3
    assert result["vulnerabilities"][0]["id"] == "CVE-2023-1234"


def test_run_trivy_error_handling():
    mock_completed_proc = MagicMock()
    mock_completed_proc.returncode = 1
    mock_completed_proc.stdout = ""
    mock_completed_proc.stderr = "Failed to pull image"

    with patch("subprocess.run", return_value=mock_completed_proc):
        result = run_trivy("invalid-image")

    assert "error" in result
    assert result["vulnerabilities"] == []


def test_run_gitleaks_container_create_failed():
    mock_create_proc = MagicMock()
    mock_create_proc.returncode = 1
    mock_create_proc.stderr = "No such image"

    with patch("subprocess.run", return_value=mock_create_proc):
        result = run_gitleaks("invalid-image")

    assert result["count"] == 0
    assert result["secrets"] == []
    assert result["message"] == "Could not analyze image"


def test_run_semgrep_container_create_failed():
    mock_create_proc = MagicMock()
    mock_create_proc.returncode = 1
    mock_create_proc.stderr = "No such image"

    with patch("subprocess.run", return_value=mock_create_proc):
        result = run_semgrep("invalid-image")

    assert result["count"] == 0
    assert result["issues"] == []
    assert result["message"] == "Could not analyze image"
