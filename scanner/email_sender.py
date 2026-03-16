"""
Email Sender - Resend Integration
Send scan reports to users
"""
import os
import logging
import base64
import resend

logger = logging.getLogger(__name__)


def send_report_email(email: str, image: str, scan_results: dict, sas_url: str, pdf_path: str = None):
    """
    Send scan report email via Resend
    
    Args:
        email: Recipient email address
        image: Scanned Docker image name
        scan_results: Scan results for summary
        sas_url: SAS URL to download report (backup link)
        pdf_path: Local path to the PDF report to attach
    """
    api_key = os.environ.get("RESEND_API_KEY")
    sender_email = os.environ.get("SENDER_EMAIL", "onboarding@resend.dev")
    
    if not api_key or "your" in api_key.lower():
        logger.warning("Resend API key not configured, skipping email")
        return
    
    resend.api_key = api_key
    
    # Extract summary info
    trivy = scan_results.get("trivy", {})
    summary = trivy.get("summary", {})
    critical = summary.get("critical", 0)
    high = summary.get("high", 0)
    gitleaks = scan_results.get("gitleaks", {})
    secrets = gitleaks.get("count", 0)
    
    # Determine status
    if critical > 0 or secrets > 0:
        status = "⚠️ Issues Found"
        status_color = "#dc3545"
    elif high > 0:
        status = "⚠️ Warnings"
        status_color = "#fd7e14"
    else:
        status = "✅ Passed"
        status_color = "#28a745"
    
    html_content = f"""
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
        <h1 style="color: #333;">Image Scanner Report</h1>
        
        <p><strong>Image:</strong> {image}</p>
        <p><strong>Status:</strong> <span style="color: {status_color}; font-weight: bold;">{status}</span></p>
        
        <h2 style="color: #333; border-bottom: 1px solid #ddd; padding-bottom: 10px;">Summary</h2>
        
        <table style="width: 100%; border-collapse: collapse; margin-bottom: 20px;">
            <tr style="background-color: #f8f9fa;">
                <td style="padding: 10px; border: 1px solid #ddd;"><strong>Critical Vulnerabilities</strong></td>
                <td style="padding: 10px; border: 1px solid #ddd; color: {'red' if critical > 0 else 'green'};">{critical}</td>
            </tr>
            <tr>
                <td style="padding: 10px; border: 1px solid #ddd;"><strong>High Vulnerabilities</strong></td>
                <td style="padding: 10px; border: 1px solid #ddd; color: {'orange' if high > 0 else 'green'};">{high}</td>
            </tr>
            <tr style="background-color: #f8f9fa;">
                <td style="padding: 10px; border: 1px solid #ddd;"><strong>Secrets Detected</strong></td>
                <td style="padding: 10px; border: 1px solid #ddd; color: {'red' if secrets > 0 else 'green'};">{secrets}</td>
            </tr>
        </table>
        
        <p style="background-color: #e8f5e9; padding: 15px; border-radius: 5px; text-align: center;">
            \U0001f4ce <strong>The full PDF report is attached to this email.</strong>
        </p>
        
        <p style="color: #666; font-size: 12px; margin-top: 30px;">
            Powered by Image Scanner
        </p>
    </div>
    """
    
    try:
        email_params = {
            "from": sender_email,
            "to": [email],
            "subject": f"Image Scanner Report: {image}",
            "html": html_content
        }
        
        # Attach PDF if available
        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                pdf_content = list(f.read())
            email_params["attachments"] = [{
                "filename": f"security_report_{image.replace('/', '_').replace(':', '_')}.pdf",
                "content": pdf_content
            }]
            logger.info(f"Attaching PDF report: {pdf_path}")
        else:
            logger.warning(f"PDF not found at {pdf_path}, sending email without attachment")
        
        resend.Emails.send(email_params)
        logger.info(f"Report email sent to {email}")
    except Exception as e:
        logger.error(f"Failed to send email: {e}")
