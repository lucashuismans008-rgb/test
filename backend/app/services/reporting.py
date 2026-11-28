import os
import csv
import io
from datetime import datetime, timezone
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from app.core.config import settings

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class ReportingService:
    @staticmethod
    def generate_pdf_report(
        title: str,
        report_type: str,
        organization_name: str,
        findings: List[Dict[str, Any]],
        summary_text: str = ""
    ) -> str:
        """
        Generates an executive, professional PDF security report.
        Includes scope, methodology, findings, risk levels, and remediation.
        """
        filename = f"cyberguard_report_{int(utc_now().timestamp())}.pdf"
        file_path = os.path.join(settings.REPORTS_DIR, filename)

        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=12
        )
        subtitle_style = ParagraphStyle(
            "DocSubtitle",
            parent=styles["Normal"],
            fontSize=11,
            textColor=colors.HexColor("#475569"),
            spaceAfter=18
        )
        h2_style = ParagraphStyle(
            "Heading2Custom",
            parent=styles["Heading2"],
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#0369a1"),
            spaceBefore=14,
            spaceAfter=8
        )
        body_style = ParagraphStyle(
            "BodyCustom",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#1e293b")
        )

        elements = []

        # Header
        elements.append(Paragraph(f"CYBERGUARD ENTERPRISE SECURITY AUDIT", title_style))
        elements.append(Paragraph(f"Report Type: <b>{report_type}</b> | Organization: <b>{organization_name}</b> | Generated: {utc_now().strftime('%Y-%m-%d %H:%M UTC')}", subtitle_style))
        elements.append(Spacer(1, 10))

        # Executive Summary
        elements.append(Paragraph("1. Executive Summary & Assessment Methodology", h2_style))
        elements.append(Paragraph(
            summary_text or "This assessment was performed strictly within authorized scope following safe, non-destructive methodologies. "
            "Evaluated security controls include TLS configuration, HTTP defensive headers, endpoint posture, and known threat intelligence indicators.",
            body_style
        ))
        elements.append(Spacer(1, 14))

        # Findings Table
        elements.append(Paragraph("2. Discovered Findings & Risk Prioritization", h2_style))
        
        table_data = [["Severity", "Finding Title", "Affected Asset", "Remediation Recommendation"]]
        for f in findings:
            sev = str(f.get("severity", "Medium"))
            title_f = str(f.get("title", "Finding"))[:35]
            asset_f = str(f.get("affected_item", "N/A"))[:30]
            remed = str(f.get("remediation", "Review and apply security patch"))[:45]
            table_data.append([sev, title_f, asset_f, remed])

        if len(table_data) == 1:
            table_data.append(["INFO", "No Critical or High Vulnerabilities Found", "Target Scope", "Maintain regular auditing."])

        table = Table(table_data, colWidths=[65, 160, 140, 175])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 20))

        # Scope and Limitations
        elements.append(Paragraph("3. Scope and Legal Attestation", h2_style))
        elements.append(Paragraph(
            "All checks executed represent non-destructive defensive evaluations. "
            "This report is confidential and intended solely for authorized personnel of the named organization.",
            body_style
        ))

        doc.build(elements)
        return filename

    @staticmethod
    def generate_csv_export(headers: List[str], rows: List[List[Any]]) -> str:
        """Exports data to CSV format string."""
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(headers)
        for row in rows:
            writer.writerow(row)
        return output.getvalue()
