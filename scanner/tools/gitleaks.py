"""
Gitleaks Wrapper - Secret Detection
"""
import subprocess
import json
import logging
import tempfile
import os

logger = logging.getLogger(__name__)


def run_gitleaks(image: str) -> dict:
    """
    Run Gitleaks secret detection on extracted image layers
    
    Args:
        image: Docker image name
    
    Returns:
        dict with secret findings
    """
    try:
        # Create temp directory for extracted files
        with tempfile.TemporaryDirectory() as tmpdir:
            # Export image filesystem
            export_path = os.path.join(tmpdir, "image")
            os.makedirs(export_path, exist_ok=True)
            
            # Create container and export filesystem
            container_id = None
            try:
                # Create container without running
                create_result = subprocess.run(
                    ["docker", "create", image],
                    capture_output=True,
                    text=True,
                    timeout=120
                )
                
                if create_result.returncode != 0:
                    logger.warning(f"Cannot create container: {create_result.stderr}")
                    return {"secrets": [], "count": 0, "message": "Could not analyze image"}
                
                container_id = create_result.stdout.strip()
                
                # Export filesystem
                export_result = subprocess.run(
                    f"docker export {container_id} | tar -xf - -C {export_path}",
                    shell=True,
                    capture_output=True,
                    timeout=300
                )
                
            finally:
                # Cleanup container
                if container_id:
                    subprocess.run(["docker", "rm", container_id], 
                                 capture_output=True, timeout=30)
            
            # Run Gitleaks on extracted files
            output_file = os.path.join(tmpdir, "gitleaks.json")
            
            result = subprocess.run(
                [
                    "gitleaks", "detect",
                    "--source", export_path,
                    "--report-format", "json",
                    "--report-path", output_file,
                    "--no-git",
                    "--exit-code", "0"  # Don't fail on findings
                ],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            # Parse results
            secrets = []
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    try:
                        findings = json.load(f)
                        for finding in findings[:10]:  # Limit to 10
                            secrets.append({
                                "rule": finding.get("RuleID", ""),
                                "file": finding.get("File", ""),
                                "line": finding.get("StartLine", 0),
                                "secret": finding.get("Secret", "")[:20] + "..."  # Truncate
                            })
                    except json.JSONDecodeError:
                        pass
            
            return {
                "count": len(secrets),
                "secrets": secrets,
                "message": "No secrets found" if not secrets else f"Found {len(secrets)} potential secrets"
            }
            
    except subprocess.TimeoutExpired:
        logger.error("Gitleaks scan timed out")
        return {"error": "Scan timed out", "secrets": [], "count": 0}
    except Exception as e:
        logger.error(f"Gitleaks scan failed: {e}")
        return {"error": str(e), "secrets": [], "count": 0}
