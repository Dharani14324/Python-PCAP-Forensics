"""JSON, CSV, SHA-256 and PDF report generation."""
from __future__ import annotations

import csv
import json
from pathlib import Path

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
except ImportError:
    colors = None

from config import PROJECT_TITLE


class ReportGenerator:
    def __init__(self, output_dir: str | Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def write_json(self, report: dict, name: str = "investigation_report.json") -> Path:
        path = self.output_dir / name
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return path

    def write_hash_report(self, extracted: list[dict], name: str = "extracted_file_hashes.csv") -> Path:
        path = self.output_dir / name
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["filename", "size_bytes", "sha256", "packet_number", "timestamp", "saved_path"])
            writer.writeheader()
            for item in extracted:
                writer.writerow({key: item.get(key, "") for key in writer.fieldnames})
        return path

    def write_findings_csv(self, findings: list[dict], name: str = "finding_summary.csv") -> Path:
        path = self.output_dir / name
        fieldnames = ["finding_id", "activity_name", "source_ip", "destination_ip", "timestamp",
                      "packet_number", "packet_numbers", "evidence", "detection_reason",
                      "confidence", "severity", "recommended_action"]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for item in findings:
                row = {key: self.value(item.get(key)) for key in fieldnames}
                row["packet_numbers"] = ",".join(map(str, item.get("packet_numbers", []))) or "Not Available"
                writer.writerow(row)
        return path

    def write_csv(self, packet_report: dict, timeline: list[dict], name: str = "packet_event_summary.csv") -> Path:
        path = self.output_dir / name
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["record_type", "timestamp", "packet_number", "source_ip", "destination_ip",
                             "protocol", "description", "category", "severity", "finding_id", "confidence"])
            for packet in packet_report.get("packets", []):
                writer.writerow(["packet", self.value(packet.get("timestamp")), self.value(packet.get("packet_number")),
                                 self.value(packet.get("source_ip")), self.value(packet.get("destination_ip")),
                                 "/".join(packet.get("protocols", [])) or "Not Available",
                                 "Packet observed", "Traffic", "Info", "", ""])
            for event in timeline:
                writer.writerow(["event", self.value(event.get("timestamp")), self.value(event.get("packet_number")),
                                 self.value(event.get("source_ip")), self.value(event.get("destination_ip")),
                                 self.value(event.get("protocol")), self.value(event.get("event_description")),
                                 self.value(event.get("category")), self.value(event.get("severity")), "", ""])
        return path

    def write_pdf(self, report: dict, name: str = "investigation_report.pdf") -> Path:
        if colors is None:
            raise ImportError("ReportLab is required. Install it with: pip install reportlab")
        path = self.output_dir / name
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold",
                                  fontSize=24, leading=29, alignment=TA_CENTER, textColor=colors.HexColor("#16324F")))
        styles.add(ParagraphStyle(name="CoverMeta", parent=styles["Normal"], fontSize=10, leading=15,
                                  alignment=TA_CENTER, textColor=colors.HexColor("#4A5568")))
        styles.add(ParagraphStyle(name="Section", parent=styles["Heading1"], fontSize=15, leading=18,
                                  textColor=colors.HexColor("#16324F"), spaceBefore=10, spaceAfter=8))
        styles.add(ParagraphStyle(name="SubSection", parent=styles["Heading2"], fontSize=11, leading=14,
                                  textColor=colors.HexColor("#263238"), spaceBefore=7, spaceAfter=5))
        styles.add(ParagraphStyle(name="Compact", parent=styles["BodyText"], fontSize=8, leading=10))

        packet = report["packet_analysis"]
        findings = report.get("findings", [])
        severity_counts = {level: sum(1 for item in findings if str(item.get("severity", "")).upper() == level)
                           for level in ("HIGH", "MEDIUM", "LOW")}

        document = SimpleDocTemplate(str(path), pagesize=letter, rightMargin=42, leftMargin=42,
                                     topMargin=44, bottomMargin=44, title=PROJECT_TITLE,
                                     author="PCAP Forensics")

        story = [Spacer(1, 1.2 * inch), Paragraph(PROJECT_TITLE, styles["CoverTitle"]), Spacer(1, 18),
                 Paragraph("Cybersecurity Investigation Report", styles["Heading2"]), Spacer(1, 30)]
        cover_rows = [["Capture", self.value(packet.get("capture_file"))],
                      ["Capture SHA-256", self.value(report.get("capture_sha256"))],
                      ["Packets analyzed", str(packet.get("total_packets", 0))],
                      ["Report generated", report.get("generated_at", "Not Available")]]
        story.append(Table([[Paragraph(str(a), styles["CoverMeta"]), Paragraph(str(b), styles["CoverMeta"])]
                           for a, b in cover_rows], colWidths=[1.4 * inch, 4.8 * inch], hAlign="CENTER"))
        story.append(Spacer(1, 36))
        story.append(Paragraph("Evidence-linked analysis - findings are indicators requiring investigation confirmation.", styles["CoverMeta"]))
        story.append(PageBreak())

        story.append(Paragraph("Executive Summary", styles["Section"]))
        summary_rows = [["Metric", "Count"], ["Packets analyzed", str(packet.get("total_packets", 0))],
                        ["Credential indicators", str(len(report.get("credentials", [])))],
                        ["HIGH findings", str(severity_counts["HIGH"])],
                        ["MEDIUM findings", str(severity_counts["MEDIUM"])],
                        ["LOW findings", str(severity_counts["LOW"])],
                        ["Extracted HTTP objects", str(len(report.get("extracted_files", [])))]]
        story.append(self._table(summary_rows, [4.9 * inch, 1.3 * inch]))
        story.append(Spacer(1, 8))
        conclusion_text = report.get("conclusion", {}).get("text", "Not Available")
        story.append(Paragraph(self.value(conclusion_text), styles["Compact"]))

        story.append(Paragraph("Network Traffic Analysis", styles["Section"]))
        hosts = packet.get("source_destinations", [])
        traffic_rows = [["Capture file", self.value(packet.get("capture_file"))],
                        ["Capture size", f"{self.value(packet.get('capture_size_bytes'))} bytes"],
                        ["Total packets", str(packet.get("total_packets", 0))],
                        ["Observed hosts", ", ".join(map(str, hosts)) if hosts else "Not Available"]]
        story.append(self._table(traffic_rows, [1.6 * inch, 4.6 * inch]))
        protocol_rows = [["Protocol", "Packet Count"]]
        for protocol, count in (packet.get("protocol_distribution", {}) or {}).items():
            protocol_rows.append([self.value(protocol), str(count)])
        if len(protocol_rows) == 1:
            protocol_rows.append(["Not Available", "0"])
        story.append(Spacer(1, 6))
        story.append(Paragraph("Protocol Distribution", styles["SubSection"]))
        story.append(self._table(protocol_rows, [4.9 * inch, 1.3 * inch]))

        story.append(Paragraph("Credential Exposure Findings", styles["Section"]))
        credentials = report.get("credentials", [])
        if credentials:
            rows = [["Protocol", "Source IP", "Destination IP", "Packet", "Username (masked)", "Password (masked)", "Confidence"]]
            for item in credentials:
                packets = ", ".join(map(str, item.get("packet_numbers", [item.get("packet_number")])))
                rows.append([self.value(item.get("protocol")), self.value(item.get("source_ip")),
                             self.value(item.get("destination_ip")), self.value(packets),
                             self.value(item.get("username")), self.value(item.get("password_masked")),
                             self.value(item.get("confidence"))])
            story.append(self._table(rows, [0.70 * inch, 1.05 * inch, 1.05 * inch, 0.55 * inch,
                                             1.05 * inch, 1.05 * inch, 0.75 * inch]))
        else:
            story.append(Paragraph("No cleartext credential evidence was identified.", styles["Compact"]))

        story.append(Paragraph("Suspicious Activity by Severity", styles["Section"]))
        for level in ("HIGH", "MEDIUM", "LOW"):
            level_items = [item for item in findings if str(item.get("severity", "")).upper() == level]
            story.append(Paragraph(f"{level} Severity Findings ({len(level_items)})", styles["SubSection"]))
            if not level_items:
                story.append(Paragraph("No findings at this severity level.", styles["Compact"]))
                continue
            for index, item in enumerate(level_items, start=1):
                packet_numbers = item.get("packet_numbers", [])
                if not packet_numbers:
                    singular = item.get("packet_number", item.get("first_packet"))
                    packet_numbers = [singular] if singular not in (None, "") else []
                packets = ", ".join(map(str, packet_numbers)) if packet_numbers else "Not Available"
                detail_rows = [
                    ["Finding ID", self.value(item.get("finding_id", f"{level}-{index:03d}")), "Activity", self.value(item.get("activity_name"))],
                    ["Source", self.value(item.get("source_ip")), "Destination", self.value(item.get("destination_ip"))],
                    ["Timestamp", self.value(item.get("timestamp")), "Packet", packets],
                    ["Confidence", self.value(item.get("confidence")), "Severity", level],
                    ["Evidence", self.value(item.get("evidence")), "Reason", self.value(item.get("detection_reason"))],
                    ["Recommended action", self.value(item.get("recommended_action")), "", ""],
                ]
                story.append(self._detail_table(detail_rows))
                story.append(Spacer(1, 6))

        story.append(PageBreak())
        story.append(Paragraph("Extracted File Analysis", styles["Section"]))
        extracted = report.get("extracted_files", [])
        if extracted:
            rows = [["Filename", "Size", "SHA-256", "Packet"]]
            for item in extracted:
                rows.append([self.value(item.get("filename")), str(item.get("size_bytes", "Not Available")),
                             self.value(item.get("sha256")), self.value(item.get("packet_number"))])
            story.append(self._table(rows, [1.7 * inch, 0.75 * inch, 3.25 * inch, 0.55 * inch]))
        else:
            story.append(Paragraph("No supported HTTP objects were extracted.", styles["Compact"]))

        story.append(Paragraph("Attack Timeline", styles["Section"]))
        timeline = [event for event in report.get("timeline", []) if event.get("category") != "Traffic"]
        if timeline:
            rows = [["Timestamp", "Category", "Source", "Destination", "Packet", "Description"]]
            for event in timeline:
                rows.append([self.value(event.get("timestamp")), self.value(event.get("category")),
                             self.value(event.get("source_ip")), self.value(event.get("destination_ip")),
                             self.value(event.get("packet_number")), self.value(event.get("event_description"))])
            story.append(self._table(rows, [1.25 * inch, 0.95 * inch, 0.85 * inch, 0.85 * inch, 0.45 * inch, 1.95 * inch]))
        else:
            story.append(Paragraph("No suspicious timeline events were recorded.", styles["Compact"]))

        story.append(Paragraph("Security Recommendations", styles["Section"]))
        recommendations = report.get("conclusion", {}).get("recommendations", [])
        if recommendations:
            for recommendation in recommendations:
                story.append(Paragraph("• " + self.value(recommendation), styles["Compact"]))
        else:
            story.append(Paragraph("Not Available", styles["Compact"]))

        story.append(Paragraph("Final Investigation Conclusion", styles["Section"]))
        story.append(Paragraph(self.value(conclusion_text), styles["Compact"]))

        document.build(story, onFirstPage=self._cover_footer, onLaterPages=self._page_footer)
        return path

    @staticmethod
    def value(value) -> str:
        if value is None:
            return "Not Available"
        text = str(value).strip()
        return text if text else "Not Available"

    def _table(self, rows: list[list[str]], col_widths: list[float] | None = None, repeat_rows: int = 1) -> Table:
        compact = ParagraphStyle(name="TableCell", fontName="Helvetica", fontSize=7.2,
                                 leading=9, textColor=colors.HexColor("#263238"), wordWrap="LTR")
        header = ParagraphStyle(name="TableHeader", fontName="Helvetica-Bold", fontSize=7.2,
                                leading=9, textColor=colors.HexColor("#16324F"))
        converted = []
        for row_index, row in enumerate(rows):
            style = header if row_index == 0 else compact
            converted.append([Paragraph(self.value(cell), style) for cell in row])
        table = Table(converted, colWidths=col_widths, repeatRows=repeat_rows, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#16324F")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B8C4CE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F7F9FB")]),
        ]))
        return table

    def _detail_table(self, rows: list[list[str]]) -> Table:
        label_style = ParagraphStyle(name="DetailLabel", fontName="Helvetica-Bold", fontSize=7.2,
                                     leading=9, textColor=colors.HexColor("#16324F"))
        value_style = ParagraphStyle(name="DetailValue", fontName="Helvetica", fontSize=7.2,
                                     leading=9, textColor=colors.HexColor("#263238"))
        converted = []
        for row in rows:
            converted.append([Paragraph(self.value(row[0]), label_style), Paragraph(self.value(row[1]), value_style),
                              Paragraph(self.value(row[2]), label_style), Paragraph(self.value(row[3]), value_style)])
        table = Table(converted, colWidths=[1.05 * inch, 2.15 * inch, 1.05 * inch, 2.05 * inch], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B8C4CE")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEF3F7")),
            ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#EEF3F7")),
            ("BACKGROUND", (0, 5), (0, 5), colors.HexColor("#EEF3F7")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("SPAN", (1, 5), (3, 5)),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return table

    @staticmethod
    def _cover_footer(canvas, document) -> None:
        canvas.saveState()
        canvas.setFillColor(colors.HexColor("#6B7C87"))
        canvas.setFont("Helvetica", 8)
        canvas.drawCentredString(letter[0] / 2, 24, "CONFIDENTIAL - CYBERSECURITY INVESTIGATION")
        canvas.restoreState()

    @staticmethod
    def _page_footer(canvas, document) -> None:
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#D5DEE5"))
        canvas.line(42, 32, letter[0] - 42, 32)
        canvas.setFillColor(colors.HexColor("#6B7C87"))
        canvas.setFont("Helvetica", 8)
        canvas.drawString(42, 20, "PCAP Forensics - Evidence-linked report")
        canvas.drawRightString(letter[0] - 42, 20, f"Page {document.page}")
        canvas.restoreState()
