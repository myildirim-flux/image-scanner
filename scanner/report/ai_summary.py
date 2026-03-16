"""
AI Summary Generator - Azure OpenAI Integration
Generates executive summary and recommendations for scan results
"""
import os
import logging
from openai import AzureOpenAI

logger = logging.getLogger(__name__)


def generate_ai_summary(scan_results: dict) -> dict:
    """
    Generate AI-powered summary and recommendations
    
    Args:
        scan_results: Combined results from all scanners
    
    Returns:
        dict with executive_summary, risk_level, recommendations
    """
    
    endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT")
    api_key = os.environ.get("AZURE_OPENAI_KEY")
    deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", "gpt-5-mini")
    
    # Fallback if Azure OpenAI not configured
    if not endpoint or not api_key or "your-resource" in endpoint.lower() or "your_" in endpoint.lower():
        return generate_fallback_summary(scan_results)
    
    try:
        client = AzureOpenAI(
            azure_endpoint=endpoint,
            api_key=api_key,
            api_version="2024-02-15-preview"
        )
        
        # Prepare DETAILED findings for AI
        trivy = scan_results.get("trivy", {})
        gitleaks = scan_results.get("gitleaks", {})
        semgrep = scan_results.get("semgrep", {})
        
        # Build detailed vulnerability list
        vuln_details = ""
        for vuln in trivy.get("vulnerabilities", [])[:15]:
            fix_info = f" (fix: upgrade to {vuln['fixed_version']})" if vuln.get("fixed_version") and vuln["fixed_version"] != "N/A" else " (no fix available)"
            vuln_details += f"- [{vuln.get('severity', '?')}] {vuln.get('id', 'Unknown')} in package '{vuln.get('package', '?')}': {vuln.get('title', 'No description')}{fix_info}\n"
        if not vuln_details:
            vuln_details = "- No vulnerabilities found\n"
        
        # Build detailed secrets list
        secret_details = ""
        for secret in gitleaks.get("secrets", []):
            secret_details += f"- Rule: {secret.get('rule', '?')} in file '{secret.get('file', '?')}' at line {secret.get('line', '?')}\n"
        if not secret_details:
            secret_details = "- No secrets found\n"
        
        # Build detailed code issues list
        code_details = ""
        for issue in semgrep.get("issues", []):
            code_details += f"- [{issue.get('severity', '?')}] {issue.get('rule', '?')} in '{issue.get('file', '?')}' line {issue.get('line', '?')}: {issue.get('message', '')}\n"
        if not code_details:
            code_details = "- No code issues found\n"
        
        summary = trivy.get("summary", {})
        findings_report = f"""Docker Image Security Scan Report
Image: {scan_results.get('image', 'Unknown')}

=== VULNERABILITY SCAN (Trivy) ===
Total: {summary.get('total', 0)} vulnerabilities ({summary.get('critical', 0)} Critical, {summary.get('high', 0)} High, {summary.get('medium', 0)} Medium)

Vulnerability Details:
{vuln_details}
=== SECRET DETECTION (Gitleaks) ===
Secrets Found: {gitleaks.get('count', 0)}
{secret_details}
=== CODE ANALYSIS (Semgrep) ===
Issues Found: {semgrep.get('count', 0)}
{code_details}"""
        
        logger.info(f"Sending detailed scan data to AI ({len(findings_report)} chars)")
        
        # Generate executive summary
        logger.info(f"Calling Azure OpenAI deployment '{deployment}' for executive summary...")
        summary_response = client.chat.completions.create(
            model=deployment,
            messages=[
                {"role": "system", "content": "You are a Docker container security expert. Based on the detailed scan results below, write a concise 3-4 sentence executive summary. Mention specific CVEs, package names, and the most critical findings. Do NOT give generic advice — be specific to THIS image."},
                {"role": "user", "content": findings_report}
            ]
        )
        executive_summary = summary_response.choices[0].message.content
        logger.info(f"AI executive summary response: {executive_summary}")
        
        # Generate recommendations
        logger.info(f"Calling Azure OpenAI deployment '{deployment}' for recommendations...")
        rec_response = client.chat.completions.create(
            model=deployment,
            messages=[
                {"role": "system", "content": "You are a Docker container security expert. Based on the detailed scan results below, provide 3-5 specific, actionable security recommendations. Reference exact package names, CVE IDs, and version numbers where applicable. Each recommendation should tell the user exactly what to do (e.g., 'Upgrade package X from version Y to Z'). Format as a numbered list."},
                {"role": "user", "content": findings_report}
            ]
        )
        recommendations = rec_response.choices[0].message.content
        logger.info(f"AI recommendations response: {recommendations}")
        
        # Safety check: if AI returned empty content, use fallback
        if not executive_summary or not recommendations:
            logger.warning("AI returned empty content, using fallback summary")
            fallback = generate_fallback_summary(scan_results)
            executive_summary = executive_summary or fallback["executive_summary"]
            recommendations = recommendations or fallback["recommendations"]
        
        # Determine risk level
        risk_level = calculate_risk_level(trivy, gitleaks, semgrep)
        
        return {
            "executive_summary": executive_summary,
            "risk_level": risk_level,
            "recommendations": recommendations
        }
        
    except Exception as e:
        logger.error(f"AI summary generation failed: {e}")
        return generate_fallback_summary(scan_results)


def calculate_risk_level(trivy: dict, gitleaks: dict, semgrep: dict) -> str:
    """Calculate overall risk level based on findings"""
    
    critical = trivy.get("summary", {}).get("critical", 0)
    high = trivy.get("summary", {}).get("high", 0)
    secrets = gitleaks.get("count", 0)
    
    if critical > 0 or secrets > 0:
        return "HIGH"
    elif high > 3:
        return "HIGH"
    elif high > 0:
        return "MEDIUM"
    else:
        return "LOW"


def generate_fallback_summary(scan_results: dict) -> dict:
    """Generate summary without AI"""
    
    trivy = scan_results.get("trivy", {})
    gitleaks = scan_results.get("gitleaks", {})
    semgrep = scan_results.get("semgrep", {})
    
    critical = trivy.get("summary", {}).get("critical", 0)
    high = trivy.get("summary", {}).get("high", 0)
    medium = trivy.get("summary", {}).get("medium", 0)
    secrets = gitleaks.get("count", 0)
    issues = semgrep.get("count", 0)
    
    risk_level = calculate_risk_level(trivy, gitleaks, semgrep)
    
    summary = f"Security scan found {critical} critical, {high} high, and {medium} medium vulnerabilities. "
    if secrets > 0:
        summary += f"{secrets} potential secrets were detected. "
    if issues > 0:
        summary += f"{issues} code quality issues were identified."
    
    recommendations = "1. Update packages with critical and high vulnerabilities.\n"
    if secrets > 0:
        recommendations += "2. Remove or rotate any exposed secrets.\n"
    else:
        recommendations += "2. Keep container images updated regularly.\n"
    recommendations += "3. Review and address code quality issues."
    
    return {
        "executive_summary": summary,
        "risk_level": risk_level,
        "recommendations": recommendations
    }
