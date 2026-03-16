"""
PDF Report Generator
Creates a professional security scan report
"""
import os
import logging
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

logger = logging.getLogger(__name__)


def generate_pdf_report(scan_results: dict, ai_sections: dict, filename: str) -> str:
    """
    Generate a PDF security scan report
    
    Args:
        scan_results: Results from security scanners
        ai_sections: AI-generated summary and recommendations
        filename: Output filename
    
    Returns:
        Path to generated PDF
    """
    
    output_path = f"/tmp/{filename}"
    doc = SimpleDocTemplate(output_path, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
    
    # Styles
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('Title', parent=styles['Title'], fontSize=20, spaceAfter=20)
    heading_style = ParagraphStyle('Heading', parent=styles['Heading2'], fontSize=14, spaceBefore=15, spaceAfter=10)
    body_style = styles['Normal']
    
    elements = []
    
    # Title
    elements.append(Paragraph("Security Scan Report", title_style))
    elements.append(Paragraph(f"<b>Image:</b> {scan_results.get('image', 'Unknown')}", body_style))
    elements.append(Paragraph(f"<b>Scan Date:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", body_style))
    elements.append(Paragraph(f"<b>Scan ID:</b> {scan_results.get('scan_id', 'N/A')}", body_style))
    elements.append(Spacer(1, 20))
    
    # Risk Level
    risk_level = ai_sections.get("risk_level", "UNKNOWN")
    risk_color = {"HIGH": "red", "MEDIUM": "orange", "LOW": "green"}.get(risk_level, "gray")
    elements.append(Paragraph(f"<b>Risk Level:</b> <font color='{risk_color}'><b>{risk_level}</b></font>", body_style))
    elements.append(Spacer(1, 15))
    
    # Executive Summary
    elements.append(Paragraph("Executive Summary", heading_style))
    elements.append(Paragraph(ai_sections.get("executive_summary", "No summary available."), body_style))
    elements.append(Spacer(1, 15))
    
    # Vulnerability Summary Table
    trivy = scan_results.get("trivy", {})
    summary = trivy.get("summary", {})
    
    elements.append(Paragraph("Vulnerability Summary", heading_style))
    vuln_data = [
        ["Severity", "Count"],
        ["Critical", str(summary.get("critical", 0))],
        ["High", str(summary.get("high", 0))],
        ["Medium", str(summary.get("medium", 0))],
        ["Total", str(summary.get("total", 0))]
    ]
    vuln_table = Table(vuln_data, colWidths=[2*inch, 1.5*inch])
    vuln_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('BACKGROUND', (0, 1), (-1, 1), colors.Color(1, 0.8, 0.8)),  # Critical - light red
        ('BACKGROUND', (0, 2), (-1, 2), colors.Color(1, 0.9, 0.8)),  # High - light orange
    ]))
    elements.append(vuln_table)
    elements.append(Spacer(1, 15))
    
    # Secrets Detection
    gitleaks = scan_results.get("gitleaks", {})
    elements.append(Paragraph("Secrets Detection", heading_style))
    secrets_count = gitleaks.get("count", 0)
    if secrets_count > 0:
        elements.append(Paragraph(f"<font color='red'><b>⚠ {secrets_count} potential secrets detected</b></font>", body_style))
    else:
        elements.append(Paragraph("<font color='green'>✓ No secrets detected</font>", body_style))
    elements.append(Spacer(1, 15))
    
    # Code Analysis
    semgrep = scan_results.get("semgrep", {})
    elements.append(Paragraph("Code Analysis", heading_style))
    issues_count = semgrep.get("count", 0)
    elements.append(Paragraph(f"Found {issues_count} code issues", body_style))
    elements.append(Spacer(1, 15))
    
    # Recommendations
    elements.append(Paragraph("Recommendations", heading_style))
    recommendations = ai_sections.get("recommendations", "No recommendations available.")
    for line in recommendations.split('\n'):
        if line.strip():
            elements.append(Paragraph(line.strip(), body_style))
    elements.append(Spacer(1, 15))
    
    # Top Vulnerabilities
    vulnerabilities = trivy.get("vulnerabilities", [])[:5]
    if vulnerabilities:
        elements.append(Paragraph("Top Vulnerabilities", heading_style))
        for vuln in vulnerabilities:
            vuln_text = f"<b>{vuln.get('id', 'N/A')}</b> ({vuln.get('severity', 'N/A')}) - {vuln.get('package', 'N/A')}"
            elements.append(Paragraph(vuln_text, body_style))
    
    # Build PDF
    doc.build(elements)
    logger.info(f"PDF report generated: {output_path}")
    
    return output_path
