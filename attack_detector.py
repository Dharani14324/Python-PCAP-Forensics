"""Transparent, configurable network attack and anomaly detection."""
from __future__ import annotations

from collections import defaultdict, Counter
import math

from config import AnalysisConfig
from utils import shannon_entropy


def evidence_packet_timestamp(evidence: dict[tuple[str, str], list[dict]], ip: str) -> str:
    packets = [packet for (evidence_ip, _), entries in evidence.items()
               for packet in entries if evidence_ip == ip]
    if not packets:
        return "Not Available"
    packets.sort(key=lambda packet: packet.get("epoch", 0) or 0)
    return packets[0].get("timestamp", "Not Available")


class AttackDetector:
    def __init__(self, config: AnalysisConfig | None = None) -> None:
        self.config = config or AnalysisConfig()

    def analyze(self, packets: list[dict], dns_packets: list[dict] | None = None) -> dict:
        port_scans = self.detect_port_scans(packets)
        arp = self.detect_arp_spoofing(packets)
        dns = self.detect_dns_anomalies(packets)
        tcp = self.detect_tcp_anomalies(packets)
        return {"port_scanning": port_scans, "arp_spoofing": arp,
                "dns_anomalies": dns, "tcp_anomalies": tcp}

    def detect_port_scans(self, packets: list[dict]) -> list[dict]:
        attempts: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for packet in packets:
            src, dst = packet["source_ip"], packet["destination_ip"]
            if not src or not dst:
                continue
            flags = packet.get("tcp_flags", "")
            if "S" in flags and "A" not in flags:
                attempts[(src, dst)].append(packet)

        findings = []
        for (src, dst), entries in attempts.items():
            ports = sorted({p["destination_port"] for p in entries if p["destination_port"] is not None})
            unique_packets = len(entries)
            epochs = [p.get("epoch") for p in entries if p.get("epoch") is not None]
            if len(epochs) >= 2:
                observation_window = max(epochs) - min(epochs)
            else:
                observation_window = 0.0
            if len(ports) >= self.config.port_scan_port_threshold and \
               unique_packets >= self.config.port_scan_attempt_threshold and \
               observation_window <= 300:
                findings.append({
                    "source_ip": src, "destination_ip": dst,
                    "unique_ports_targeted": len(ports),
                    "syn_attempt_count": unique_packets,
                    "first_packet": entries[0]["packet_number"],
                    "last_packet": entries[-1]["packet_number"],
                    "packet_numbers": [p["packet_number"] for p in entries[:100]],
                    "classification": "Suspicious SYN scan indicator",
                    "activity_name": "TCP SYN port scan indicator",
                    "timestamp": entries[0].get("timestamp", "Not Available"),
                    "destination_ip": dst,
                    "confidence": "Medium",
                    "severity": "High",
                    "detection_reason": f"{unique_packets} SYN-only attempts targeted {len(ports)} destination ports within {observation_window:.2f} seconds.",
                    "recommended_action": "Review the source host, firewall/SYN telemetry, and validate whether authorized scanning occurred.",
                    "evidence": f"Observed {unique_packets} SYN-only attempts across {len(ports)} destination ports.",
                })
        return findings

    @staticmethod
    def detect_arp_spoofing(packets: list[dict]) -> list[dict]:
        mappings: dict[str, set[str]] = defaultdict(set)
        evidence: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for packet in packets:
            ip, mac = packet.get("arp_psrc", ""), packet.get("arp_hwsrc", "")
            if ip and mac and packet.get("arp_op") in (1, 2):
                valid_mac = mac.lower() not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")
                if valid_mac:
                    mappings[ip].add(mac)
                    evidence[(ip, mac)].append(packet)

        findings = []
        for ip, macs in mappings.items():
            if len(macs) > 1:
                packet_numbers = sorted({p["packet_number"] for key in evidence for p in evidence[key] if key[0] == ip})
                findings.append({
                    "ip_address": ip,
                    "mac_addresses": sorted(macs),
                    "packet_numbers": packet_numbers,
                    "classification": "Suspicious conflicting IP-to-MAC mappings",
                    "activity_name": "Conflicting ARP IP-to-MAC mapping",
                    "timestamp": evidence_packet_timestamp(evidence, ip),
                    "destination_ip": "Not Available",
                    "confidence": "Medium",
                    "severity": "High",
                    "detection_reason": f"Observed {len(macs)} MAC addresses for the same IP address.",
                    "recommended_action": "Verify switch and endpoint ARP tables, isolate the conflicting endpoint, and check for spoofing tools.",
                    "evidence": f"IP {ip} was associated with {len(macs)} different MAC addresses.",
                })
        return findings

    def detect_dns_anomalies(self, packets: list[dict]) -> list[dict]:
        findings = []
        query_counts: Counter[str] = Counter()
        for packet in packets:
            for domain in packet.get("dns_queries", []):
                query_counts[domain.lower()] += 1
                labels = domain.split(".")
                max_label = max((len(x) for x in labels), default=0)
                entropy = shannon_entropy(domain)
                reasons = []
                if len(domain) >= self.config.dns_query_length_threshold:
                    reasons.append("query length exceeds configured threshold")
                if max_label >= 32:
                    reasons.append("unusually long DNS label")
                if entropy >= self.config.dns_entropy_threshold:
                    reasons.append("high character entropy")
                if any(domain.lower().endswith(tld) for tld in self.config.suspicious_tlds):
                    reasons.append("domain uses a configured suspicious TLD")
                if reasons:
                    findings.append({
                        "domain": domain,
                        "source_ip": packet["source_ip"],
                        "destination_ip": packet["destination_ip"],
                        "packet_number": packet["packet_number"],
                        "packet_numbers": [packet["packet_number"]],
                        "timestamp": packet["timestamp"],
                        "classification": "Suspicious DNS query indicator",
                        "confidence": "Low",
                        "severity": "Medium" if len(reasons) >= 2 else "Low",
                        "activity_name": "Suspicious DNS query indicator",
                        "destination_ip": packet["destination_ip"],
                        "detection_reason": "; ".join(reasons),
                        "recommended_action": "Validate the queried domain against threat intelligence and endpoint DNS/proxy logs.",
                        "reasons": reasons,
                        "evidence": "; ".join(reasons),
                    })
        return findings

    def detect_tcp_anomalies(self, packets: list[dict]) -> list[dict]:
        seq_counts: Counter[tuple[str, str, int, int, int]] = Counter()
        seq_examples: dict[tuple[str, str, int, int, int], list[dict]] = defaultdict(list)
        for packet in packets:
            if packet.get("transport") == "TCP" and packet.get("tcp_seq") is not None:
                key = (packet["source_ip"], packet["destination_ip"], packet["source_port"] or 0,
                       packet["destination_port"] or 0, packet["tcp_seq"])
                seq_counts[key] += 1
                seq_examples[key].append(packet)

        findings = []
        for key, count in seq_counts.items():
            if count >= self.config.retransmission_threshold:
                examples = seq_examples[key]
                findings.append({
                    "source_ip": key[0], "destination_ip": key[1],
                    "source_port": key[2], "destination_port": key[3],
                    "tcp_sequence": key[4], "repeat_count": count,
                    "packet_numbers": [p["packet_number"] for p in examples],
                    "classification": "Repeated TCP sequence indicator",
                    "confidence": "Medium",
                    "severity": "Medium",
                    "activity_name": "Repeated TCP sequence number",
                    "timestamp": examples[0].get("timestamp", "Not Available"),
                    "detection_reason": f"The same TCP sequence number appeared {count} times.",
                    "recommended_action": "Correlate repeated packets with packet loss and retransmission telemetry before classifying the event.",
                    "evidence": f"The same TCP sequence number appeared {count} times.",
                })
        return findings
