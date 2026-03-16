"""
Trivy Wrapper - Vulnerability Scanning
"""
import subprocess
import json
import logging

logger = logging.getLogger(__name__)


def run_trivy(image: str) -> dict:
    """
    Run Trivy vulnerability scan on a Docker image
    
    Args:
        image: Docker image name (e.g., 'nginx:latest')
    
    Returns:
        dict with vulnerability findings
    """
    try:
        result = subprocess.run(
            [
                "trivy", "image",
                "--format", "json",
                "--severity", "CRITICAL,HIGH,MEDIUM",
                "--quiet",
                image
            ],
            capture_output=True,
            text=True,
            timeout=600  # 10 minute timeout
        )
        
        if result.returncode != 0 and not result.stdout:
            logger.warning(f"Trivy warning: {result.stderr}")
            return {"error": result.stderr, "vulnerabilities": []}
        
        try:
            data = json.loads(result.stdout) if result.stdout else {}
        except json.JSONDecodeError:
            return {"error": "Failed to parse Trivy output", "vulnerabilities": []}
        
        # Extract vulnerability summary
        vulnerabilities = []
        total_critical = 0
        total_high = 0
        total_medium = 0
        
        for result_item in data.get("Results", []):
            for vuln in result_item.get("Vulnerabilities", []):
                severity = vuln.get("Severity", "UNKNOWN")
                if severity == "CRITICAL":
                    total_critical += 1
                elif severity == "HIGH":
                    total_high += 1
                elif severity == "MEDIUM":
                    total_medium += 1
                
                vulnerabilities.append({
                    "id": vuln.get("VulnerabilityID", ""),
                    "package": vuln.get("PkgName", ""),
                    "severity": severity,
                    "title": vuln.get("Title", ""),
                    "fixed_version": vuln.get("FixedVersion", "N/A")
                })
        
        return {
            "summary": {
                "critical": total_critical,
                "high": total_high,
                "medium": total_medium,
                "total": len(vulnerabilities)
            },
            "vulnerabilities": vulnerabilities[:20]  # Limit to top 20
        }
        
    except subprocess.TimeoutExpired:
        logger.error("Trivy scan timed out")
        return {"error": "Scan timed out", "vulnerabilities": []}
    except Exception as e:
        logger.error(f"Trivy scan failed: {e}")
        return {"error": str(e), "vulnerabilities": []}
