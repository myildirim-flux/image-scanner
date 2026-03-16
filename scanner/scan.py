"""
Security Scanner - Main Entry Point
Runs Trivy, Gitleaks, Semgrep on a Docker image and generates a report
"""
import os
import sys
import json
import logging
from datetime import datetime

from tools.trivy import run_trivy
from tools.gitleaks import run_gitleaks
from tools.semgrep import run_semgrep
from report.generator import generate_pdf_report
from report.ai_summary import generate_ai_summary
from storage import upload_report, generate_sas_url
from email_sender import send_report_email

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main scanner function"""
    
    # Get environment variables
    scan_id = os.environ.get("SCAN_ID", "local")
    target_image = os.environ.get("TARGET_IMAGE")
    email = os.environ.get("EMAIL")
    report_filename = os.environ.get("REPORT_FILENAME")
    
    if not target_image:
        logger.error("TARGET_IMAGE environment variable not set")
        sys.exit(1)
    
    logger.info(f"Starting scan {scan_id} for image: {target_image}")
    
    try:
        # Run security scans
        logger.info("Running Trivy vulnerability scan...")
        trivy_results = run_trivy(target_image)
        
        logger.info("Running Gitleaks secret detection...")
        gitleaks_results = run_gitleaks(target_image)
        
        logger.info("Running Semgrep code analysis...")
        semgrep_results = run_semgrep(target_image)
        
        # Collect results
        scan_results = {
            "scan_id": scan_id,
            "image": target_image,
            "timestamp": datetime.utcnow().isoformat(),
            "trivy": trivy_results,
            "gitleaks": gitleaks_results,
            "semgrep": semgrep_results
        }
        
        # Generate AI summary and recommendations
        logger.info("Generating AI summary...")
        ai_sections = generate_ai_summary(scan_results)
        
        # Generate PDF report
        logger.info("Generating PDF report...")
        pdf_path = generate_pdf_report(scan_results, ai_sections, report_filename)
        
        # Upload to blob storage
        logger.info("Uploading report to blob storage...")
        blob_url = upload_report(pdf_path, report_filename)
        
        # Generate SAS URL
        sas_url = generate_sas_url(report_filename)
        
        # Send email
        if email:
            logger.info(f"Sending report to {email}...")
            send_report_email(email, target_image, scan_results, sas_url, pdf_path=pdf_path)
        
        logger.info(f"Scan {scan_id} completed successfully!")
        logger.info(f"Report URL: {sas_url}")
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        sys.exit(1)
    finally:
        # Trigger cleanup
        cleanup_url = os.environ.get("CLEANUP_URL")
        if cleanup_url:
            logger.info("Triggering container cleanup...")
            try:
                import requests
                # Fire and forget - short timeout because the container will be deleted
                requests.post(cleanup_url, timeout=5)
            except requests.exceptions.Timeout:
                # Timeout is expected since the container is deleting itself
                logger.info("Cleanup request sent (timeout expected)")
            except Exception as e:
                logger.error(f"Failed to trigger cleanup: {e}")


if __name__ == "__main__":
    main()
