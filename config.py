"""Configurable thresholds and application constants."""
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AnalysisConfig:
    port_scan_port_threshold: int = 10
    port_scan_attempt_threshold: int = 15
    dns_query_length_threshold: int = 50
    dns_entropy_threshold: float = 3.4
    retransmission_threshold: int = 3
    max_packet_bytes: int = 64 * 1024
    max_extracted_size: int = 50 * 1024 * 1024
    suspicious_tlds: tuple[str, ...] = field(default_factory=lambda: (
        ".ru", ".cn", ".tk", ".top", ".xyz", ".zip"
    ))


PROJECT_TITLE = "PCAP Forensics & Cleartext Credential Hunting – Automated Network Threat Analysis Tool"
DEFAULT_OUTPUT_DIR = Path("reports")
DEFAULT_EXTRACT_DIR = Path("extracted_files")
SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}
