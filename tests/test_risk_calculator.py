import pytest
from scanner.report.ai_summary import calculate_risk_level, generate_fallback_summary


def test_calculate_risk_level_high_on_critical_vulnerability():
    trivy = {"summary": {"critical": 1, "high": 0, "medium": 0}}
    gitleaks = {"count": 0}
    semgrep = {"count": 0}
    assert calculate_risk_level(trivy, gitleaks, semgrep) == "HIGH"


def test_calculate_risk_level_high_on_secrets():
    trivy = {"summary": {"critical": 0, "high": 0, "medium": 0}}
    gitleaks = {"count": 2}
    semgrep = {"count": 0}
    assert calculate_risk_level(trivy, gitleaks, semgrep) == "HIGH"


def test_calculate_risk_level_high_on_many_high_vulnerabilities():
    trivy = {"summary": {"critical": 0, "high": 4, "medium": 0}}
    gitleaks = {"count": 0}
    semgrep = {"count": 0}
    assert calculate_risk_level(trivy, gitleaks, semgrep) == "HIGH"


def test_calculate_risk_level_medium_on_some_high_vulnerabilities():
    trivy = {"summary": {"critical": 0, "high": 2, "medium": 5}}
    gitleaks = {"count": 0}
    semgrep = {"count": 0}
    assert calculate_risk_level(trivy, gitleaks, semgrep) == "MEDIUM"


def test_calculate_risk_level_low_on_clean_or_medium_only():
    trivy = {"summary": {"critical": 0, "high": 0, "medium": 3}}
    gitleaks = {"count": 0}
    semgrep = {"count": 0}
    assert calculate_risk_level(trivy, gitleaks, semgrep) == "LOW"


def test_generate_fallback_summary_structure():
    scan_results = {
        "trivy": {"summary": {"critical": 1, "high": 2, "medium": 3}},
        "gitleaks": {"count": 1},
        "semgrep": {"count": 2},
    }
    result = generate_fallback_summary(scan_results)

    assert "executive_summary" in result
    assert "risk_level" in result
    assert "recommendations" in result
    assert result["risk_level"] == "HIGH"
    assert "1 critical, 2 high, and 3 medium vulnerabilities" in result["executive_summary"]
    assert "1 potential secrets" in result["executive_summary"]
    assert "2 code quality issues" in result["executive_summary"]
