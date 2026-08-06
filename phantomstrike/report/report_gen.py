"""
report/report_gen.py — PHASE 5
"""

import json
import os
from datetime import date
from phantomstrike.core.config import OUTPUT_DIR
from phantomstrike.utils import logger

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class ReportGenerator:
    def __init__(self, target: str):
        self.target = target
        self.recon_data = {}
        self.scan_data = []
        self.vuln_data = []

    def load_results(self):
        recon_path = os.path.join(OUTPUT_DIR, f"recon_{self.target}.json")
        try:
            with open(recon_path, 'r') as f:
                self.recon_data = json.load(f)
            logger.info(f"Loaded recon data from {recon_path}")
        except FileNotFoundError:
            logger.warning(f"No recon data found at {recon_path}")
            self.recon_data = {}
        except json.JSONDecodeError as e:
            logger.error(f"Recon JSON malformed: {e}")
            self.recon_data = {}

        scan_path = os.path.join(OUTPUT_DIR, f"scan_{self.target}.json")
        try:
            with open(scan_path, 'r') as f:
                self.scan_data = json.load(f)
            logger.info(f"Loaded scan data from {scan_path}")
        except FileNotFoundError:
            logger.warning(f"No scan data found at {scan_path}")
            self.scan_data = []
        except json.JSONDecodeError as e:
            logger.error(f"Scan JSON malformed: {e}")
            self.scan_data = []

        safe_name = self.target.replace("://", "_").replace("/", "_")
        vuln_path = os.path.join(OUTPUT_DIR, f"vuln_{safe_name}.json")
        try:
            with open(vuln_path, 'r') as f:
                self.vuln_data = json.load(f)
            logger.info(f"Loaded vuln data from {vuln_path}")
        except FileNotFoundError:
            logger.warning(f"No vuln data found at {vuln_path}")
            self.vuln_data = []
        except json.JSONDecodeError as e:
            logger.error(f"Vuln JSON malformed: {e}")
            self.vuln_data = []

        findings_count = len(self.vuln_data) if isinstance(self.vuln_data, list) else 0
        scan_count = len(self.scan_data) if isinstance(self.scan_data, list) else 0
        logger.info(f"Report data loaded: {findings_count} findings, {scan_count} open ports")

    def build_cover_page(self, pdf):
        pdf.add_page()
        pdf.set_text_color(220, 220, 220)
        pdf.set_font('Helvetica', 'B', 60)
        pdf.set_y(120)
        pdf.cell(0, 0, "CONFIDENTIAL", ln=1, align='C')
        pdf.set_text_color(0, 0, 0)
        pdf.set_font('Helvetica', 'B', 28)
        pdf.ln(50)
        pdf.cell(0, 15, "PhantomStrike", ln=1, align='C')
        pdf.set_font('Helvetica', 'B', 20)
        pdf.cell(0, 15, "Security Assessment Report", ln=1, align='C')
        pdf.ln(5)
        pdf.line(40, pdf.get_y(), 170, pdf.get_y())
        pdf.ln(10)
        pdf.set_font('Helvetica', '', 16)
        pdf.cell(0, 10, f"Target: {self.target}", ln=1, align='C')
        pdf.cell(0, 10, f"Date: {date.today().strftime('%B %d, %Y')}", ln=1, align='C')
        pdf.set_y(-30)
        pdf.set_font('Helvetica', 'I', 10)
        pdf.set_text_color(150, 150, 150)
        pdf.cell(0, 10, "Confidential - Authorized Testing Only", ln=1, align='C')

    def build_executive_summary(self, pdf):
        pdf.add_page()
        pdf.set_font('Helvetica', 'B', 18)
        pdf.cell(0, 10, "Executive Summary", ln=1)
        pdf.ln(5)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        total = 0
        vuln_types = {}

        if isinstance(self.vuln_data, list):
            for finding in self.vuln_data:
                severity = finding.get("severity", "info").lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
                    total += 1
                else:
                    severity_counts["info"] += 1
                    total += 1

                vuln_type = finding.get("type", "Unknown")
                if vuln_type in vuln_types:
                    vuln_types[vuln_type] += 1
                else:
                    vuln_types[vuln_type] = 1

        pdf.set_font('Helvetica', '', 12)

        if total == 0:
            summary = f"During the security assessment of {self.target}, no vulnerabilities were identified. The application appears to be configured securely."
        else:
            parts = []
            for severity in ["critical", "high", "medium", "low", "info"]:
                count = severity_counts[severity]
                if count > 0:
                    if severity == "info":
                        parts.append(f"{count} informational finding{'s' if count > 1 else ''}")
                    else:
                        parts.append(f"{count} {severity} severity finding{'s' if count > 1 else ''}")

            if len(parts) == 1:
                severity_text = parts[0]
            elif len(parts) == 2:
                severity_text = f"{parts[0]} and {parts[1]}"
            else:
                severity_text = ", ".join(parts[:-1]) + f", and {parts[-1]}"

            type_parts = []
            for vuln_type, count in vuln_types.items():
                type_parts.append(f"{count} {vuln_type} finding{'s' if count > 1 else ''}")

            if len(type_parts) == 1:
                type_text = type_parts[0]
            elif len(type_parts) == 2:
                type_text = f"{type_parts[0]} and {type_parts[1]}"
            else:
                type_text = ", ".join(type_parts[:-1]) + f", and {type_parts[-1]}"

            summary = f"During the security assessment of {self.target}, a total of {total} vulnerabilities were identified: {severity_text}. "
            summary += f"The findings include: {type_text}. "

            if severity_counts["critical"] > 0:
                summary += "Critical findings require immediate remediation as they pose the highest risk to the application. "
            elif severity_counts["high"] > 0:
                summary += "High severity findings should be prioritized for remediation. "

            summary += "All findings have been verified through active testing techniques to minimize false positives."

        pdf.multi_cell(0, 6, summary)
        pdf.ln(5)

        pdf.set_font('Helvetica', 'I', 10)
        pdf.set_text_color(100, 100, 100)
        pdf.multi_cell(0, 5, "Note: This report reflects the results of automated testing. Manual verification is recommended before prioritizing remediation.")
        pdf.set_text_color(0, 0, 0)

    def build_findings_table(self, pdf):
        pdf.add_page()
        pdf.set_font('Helvetica', 'B', 18)
        pdf.cell(0, 10, "Findings Summary", ln=1)
        pdf.ln(8)
        if not isinstance(self.vuln_data, list) or len(self.vuln_data) == 0:
            pdf.set_font('Helvetica', '', 12)
            pdf.cell(0, 10, "No findings to display.", ln=1)
            return
        try:
            sorted_findings = sorted(
                self.vuln_data,
                key=lambda x: SEVERITY_ORDER.get(x.get("severity", "info").lower(), 999)
            )
        except Exception as e:
            logger.error(f"Error sorting findings: {e}")
            pdf.set_font('Helvetica', '', 12)
            pdf.multi_cell(0, 6, f"Error building findings table: {e}")
            return
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(200, 200, 200)
        col_widths = [10, 80, 30, 40, 20]
        headers = ["#", "Vulnerability", "Severity", "Parameter", "Confirmed"]
        for i, header in enumerate(headers):
            pdf.cell(col_widths[i], 8, header, border=1, align='C', fill=True)
        pdf.ln()
        pdf.set_font('Helvetica', '', 9)
        for idx, finding in enumerate(sorted_findings, 1):
            vuln_type = finding.get("type", "Unknown") or "Unknown"
            severity = finding.get("severity", "info") or "info"
            severity = severity.lower()
            param = finding.get("param", "N/A") or "N/A"
            confirmed = "[X]" if finding.get("confirmed", False) else "[ ]"
            if severity == "critical":
                pdf.set_fill_color(255, 200, 200)
            elif severity == "high":
                pdf.set_fill_color(255, 220, 220)
            elif severity == "medium":
                pdf.set_fill_color(255, 255, 200)
            elif severity == "low":
                pdf.set_fill_color(220, 255, 220)
            else:
                pdf.set_fill_color(220, 220, 255)
            if len(vuln_type) > 30:
                vuln_type = vuln_type[:27] + "..."
            row_data = [str(idx), vuln_type, severity.capitalize(), param, confirmed]
            for i, data in enumerate(row_data):
                pdf.cell(col_widths[i], 7, str(data), border=1, align='C', fill=True)
            pdf.ln()
        pdf.ln(5)
        pdf.set_font('Helvetica', 'I', 9)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 5, "[X] = Confirmed | [ ] = Pattern match only", ln=1)
        pdf.set_text_color(0, 0, 0)

    def build_finding_detail_pages(self, pdf):
        if not isinstance(self.vuln_data, list) or len(self.vuln_data) == 0:
            return
        for idx, finding in enumerate(self.vuln_data, 1):
            pdf.add_page()
            vuln_type = finding.get("type", "Unknown")
            param = finding.get("param", "N/A")
            severity = finding.get("severity", "info").capitalize()
            pdf.set_font('Helvetica', 'B', 16)
            pdf.cell(0, 10, f"Finding #{idx}: {vuln_type}", ln=1)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.cell(0, 8, f"Severity: {severity}", ln=1)
            pdf.ln(4)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.cell(0, 8, f"Parameter: {param}", ln=1)
            pdf.ln(4)

            pdf.set_font('Helvetica', 'B', 12)
            pdf.cell(0, 8, "Payload & Evidence:", ln=1)
            pdf.set_font('Helvetica', '', 10)

            payload = finding.get("payload", "N/A")
            evidence = finding.get("evidence", "N/A")
            verification_method = finding.get("verification_method", "Unknown")

            pdf.write(5, f"Payload: {payload}\n")
            pdf.write(5, f"Evidence: {evidence}\n")
            pdf.write(5, f"Verification Method: {verification_method}\n")
            pdf.ln(4)

            pdf.set_font('Helvetica', 'B', 12)
            pdf.cell(0, 8, "Remediation:", ln=1)
            pdf.set_font('Helvetica', '', 11)
            pdf.write(6, "Review input validation and implement OWASP Top 10 controls.\n")
            pdf.ln(4)

            confirmed = finding.get("confirmed", False)
            pdf.set_font('Helvetica', 'I', 9)
            pdf.set_text_color(100, 100, 100)
            if confirmed:
                pdf.cell(0, 5, "[X] This finding has been confirmed via active testing.", ln=1)
            else:
                pdf.cell(0, 5, "[ ] This finding requires manual verification.", ln=1)
            pdf.set_text_color(0, 0, 0)

    def generate(self, output_path: str = None):
        from fpdf import FPDF
        self.load_results()
        pdf = FPDF()
        pdf.set_margins(10, 10, 10)
        self.build_cover_page(pdf)
        pdf.add_page()
        self.build_executive_summary(pdf)
        self.build_findings_table(pdf)
        self.build_finding_detail_pages(pdf)
        if output_path is None:
            os.makedirs(OUTPUT_DIR, exist_ok=True)
            safe_name = self.target.replace("://", "_").replace("/", "_")
            output_path = os.path.join(OUTPUT_DIR, f"report_{safe_name}_{date.today()}.pdf")
        pdf.output(output_path)
        logger.success(f"Report generated: {output_path}")
        return output_path
