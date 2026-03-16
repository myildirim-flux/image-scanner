"""
Semgrep Wrapper - Static Code Analysis
"""
import subprocess
import json
import logging
import tempfile
import os

logger = logging.getLogger(__name__)


def run_semgrep(image: str) -> dict:
    """
    Run Semgrep static analysis on extracted image code
    
    Args:
        image: Docker image name
    
    Returns:
        dict with code issue findings
    """
    try:
        # Create temp directory for extracted files
        with tempfile.TemporaryDirectory() as tmpdir:
            export_path = os.path.join(tmpdir, "image")
            os.makedirs(export_path, exist_ok=True)
            
            # Create container and export filesystem
            container_id = None
            try:
                create_result = subprocess.run(
                    ["docker", "create", image],
                    capture_output=True,
                    text=True,
                    timeout=120
                )
                
                if create_result.returncode != 0:
                    return {"issues": [], "count": 0, "message": "Could not analyze image"}
                
                container_id = create_result.stdout.strip()
                
                # Export filesystem
                subprocess.run(
                    f"docker export {container_id} | tar -xf - -C {export_path}",
                    shell=True,
                    capture_output=True,
                    timeout=300
                )
                
            finally:
                if container_id:
                    subprocess.run(["docker", "rm", container_id], 
                                 capture_output=True, timeout=30)
            
            # Run Semgrep with security rules
            result = subprocess.run(
                [
                    "semgrep", "scan",
                    "--config", "auto",
                    "--json",
                    "--quiet",
                    "--timeout", "60",
                    export_path
                ],
                capture_output=True,
                text=True,
                timeout=600
            )
            
            # Parse results
            issues = []
            try:
                data = json.loads(result.stdout) if result.stdout else {}
                for finding in data.get("results", [])[:15]:  # Limit to 15
                    issues.append({
                        "rule": finding.get("check_id", "").split(".")[-1],
                        "severity": finding.get("extra", {}).get("severity", "INFO"),
                        "file": finding.get("path", ""),
                        "line": finding.get("start", {}).get("line", 0),
                        "message": finding.get("extra", {}).get("message", "")[:100]
                    })
            except json.JSONDecodeError:
                logger.warning("Could not parse Semgrep output")
            
            return {
                "count": len(issues),
                "issues": issues,
                "message": "No issues found" if not issues else f"Found {len(issues)} issues"
            }
            
    except subprocess.TimeoutExpired:
        logger.error("Semgrep scan timed out")
        return {"error": "Scan timed out", "issues": [], "count": 0}
    except Exception as e:
        logger.error(f"Semgrep scan failed: {e}")
        return {"error": str(e), "issues": [], "count": 0}
