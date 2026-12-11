"""Command-line entry point for PCAP forensic analysis."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from config import AnalysisConfig, DEFAULT_OUTPUT_DIR, DEFAULT_EXTRACT_DIR
from utils import setup_logging, validate_capture, sha256_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze PCAP/PCAPNG files for network threats and cleartext credential evidence.")
    parser.add_argument("-f", "--file", required=True, help="Path to a .pcap or .pcapng capture")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT_DIR), help="Directory for generated reports")
    parser.add_argument("--extract-dir", default=str(DEFAULT_EXTRACT_DIR), help="Directory for extracted HTTP objects")
    parser.add_argument("--format", choices=("pdf", "json", "csv", "all"), default="all", help="Report format")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--max-packets", type=int, default=None, help="Limit packets read (resource control)")
    parser.add_argument("--port-threshold", type=int, default=10, help="Unique SYN ports required for scan indicator")
    parser.add_argument("--scan-attempt-threshold", type=int, default=15, help="SYN attempts required for scan indicator")
    parser.add_argument("--retransmission-threshold", type=int, default=3, help="Repeated TCP sequence observations")
    return parser


def normalized_findings(credentials: list[dict], attacks: dict) -> list[dict]:
    findings: list[dict] = []
    findings.extend(credentials)
    for attack_items in attacks.values():
        findings.extend(attack_items)

    normalized = []
    for index, item in enumerate(findings, start=1):
        packet_numbers = item.get("packet_numbers", [])
        if not packet_numbers:
            packet = item.get("packet_number", item.get("first_packet"))
            packet_numbers = [packet] if packet not in (None, "") else []
        normalized.append({
            "finding_id": f"FID-{index:03d}",
            "activity_name": item.get("activity_name") or item.get("classification") or item.get("protocol") or "Observed indicator",
            "source_ip": item.get("source_ip") or item.get("ip_address") or "Not Available",
            "destination_ip": item.get("destination_ip") or "Not Available",
            "timestamp": item.get("timestamp") or "Not Available",
            "packet_number": item.get("packet_number") or (packet_numbers[0] if packet_numbers else "Not Available"),
            "packet_numbers": packet_numbers,
            "evidence": item.get("evidence") or item.get("detection_reason") or "Not Available",
            "detection_reason": item.get("detection_reason") or item.get("evidence") or "Not Available",
            "confidence": item.get("confidence") or "Low",
            "severity": str(item.get("severity") or "Low").title().upper(),
            "recommended_action": item.get("recommended_action") or "Investigate supporting telemetry and preserve the capture evidence.",
        })
    return normalized


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = setup_logging(args.verbose)

    try:
        validate_capture(Path(args.file))
        from packet_analyzer import PacketAnalyzer
        from credential_detector import CredentialDetector
        from attack_detector import AttackDetector
        from file_extractor import HTTPFileExtractor
        from timeline import TimelineBuilder
        from report_generator import ReportGenerator

        config = AnalysisConfig(
            port_scan_port_threshold=args.port_threshold,
            port_scan_attempt_threshold=args.scan_attempt_threshold,
            retransmission_threshold=args.retransmission_threshold,
        )

        logger.info("Reading capture: %s", args.file)
        analyzer = PacketAnalyzer(args.file, max_packets=args.max_packets)
        packet_report = analyzer.analyze()
        logger.info("Packet count: %d", packet_report["total_packets"])

        credentials = CredentialDetector().detect(packet_report["packets"])
        attacks = AttackDetector(config).analyze(packet_report["packets"])

        logger.info("Protocols: %s", ", ".join(packet_report["protocol_distribution"]) or "None")
        suspicious_count = sum(len(values) for values in attacks.values()) + len(credentials)
        logger.info("Suspicious indicators: %d", suspicious_count)

        extractor = HTTPFileExtractor(args.extract_dir, max_size=config.max_extracted_size)
        extracted = extractor.extract(packet_report["packets"])
        logger.info("Extracted HTTP objects: %d", len(extracted))

        timeline = TimelineBuilder().build(packet_report["packets"], credentials, attacks, extracted)

        recommendations = [
            "Replace FTP, Telnet, and HTTP Basic authentication with encrypted, authenticated protocols.",
            "Rotate credentials if a cleartext credential indicator is confirmed to contain valid secrets.",
            "Investigate identified scan, DNS, TCP, and ARP indicators with host and endpoint telemetry.",
            "Restrict ARP and network management traffic using switch protections and DHCP snooping.",
            "Preserve the original capture and extracted evidence as read-only forensic artifacts.",
        ]
        conclusion = {
            "text": (f"Analysis completed for {packet_report['total_packets']} packets. "
                     f"Observed {len(credentials)} cleartext credential indicators and "
                     f"{suspicious_count - len(credentials)} suspicious network indicators. "
                     "These findings are evidence-linked indicators, not automatic proof of compromise; "
                     "validation against endpoint and system logs is required."),
            "recommendations": recommendations,
        }

        sanitized_packet_report = dict(packet_report)
        sanitized_packet_report["packets"] = [
            {key: value for key, value in packet.items() if key != "payload"}
            for packet in packet_report["packets"]
        ]

        findings = normalized_findings(credentials, attacks)
        report = {
            "project_title": __import__("config").PROJECT_TITLE,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "capture_sha256": sha256_file(Path(args.file)),
            "packet_analysis": sanitized_packet_report,
            "credentials": credentials,
            "attacks": attacks,
            "findings": findings,
            "extracted_files": extracted,
            "timeline": timeline,
            "conclusion": conclusion,
        }

        generator = ReportGenerator(args.output)
        generated: list[Path] = []
        if args.format in ("json", "all"):
            generated.append(generator.write_json(report))
        if args.format in ("csv", "all"):
            generated.append(generator.write_csv(packet_report, timeline))
            generated.append(generator.write_findings_csv(findings))
        generated.append(generator.write_hash_report(extracted))
        if args.format in ("pdf", "all"):
            generated.append(generator.write_pdf(report))

        for path in generated:
            logger.info("Report generated: %s", path)
        logger.info("Analysis complete")
        return 0

    except ImportError as exc:
        logger.error("Missing dependency: %s", exc)
        print("Install dependencies with: pip install -r requirements.txt", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError) as exc:
        logger.error("Input or file error: %s", exc)
        return 2
    except Exception as exc:
        logger.exception("Analysis failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
