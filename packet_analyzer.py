"""PCAP ingestion and packet-level traffic analysis."""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterator

try:
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Raw, PcapReader, PcapNgReader
except ImportError as exc:
    raise ImportError("Scapy is required. Install it with: pip install scapy") from exc

from utils import timestamp, validate_capture


class PacketAnalyzer:
    """Read a capture and produce packet summaries and aggregate traffic facts."""

    def __init__(self, capture_path: str | Path, max_packets: int | None = None) -> None:
        self.capture_path = Path(capture_path)
        self.max_packets = max_packets
        self.packets: list[dict] = []
        self.protocol_distribution: Counter[str] = Counter()
        self.conversations: Counter[tuple[str, str, str, int, int]] = Counter()
        self.host_communication: Counter[tuple[str, str]] = Counter()
        self.host_counts: Counter[str] = Counter()

    def read_packets(self) -> Iterator:
        validate_capture(self.capture_path)
        reader_cls = PcapNgReader if self.capture_path.suffix.lower() == ".pcapng" else PcapReader
        with reader_cls(str(self.capture_path)) as packets:
            for index, packet in enumerate(packets, start=1):
                if self.max_packets is not None and index > self.max_packets:
                    break
                yield index, packet

    def analyze(self) -> dict:
        for packet_number, packet in self.read_packets():
            summary = self._summarize_packet(packet_number, packet)
            self.packets.append(summary)
            for protocol in summary["protocols"]:
                self.protocol_distribution[protocol] += 1
            src, dst = summary["source_ip"], summary["destination_ip"]
            if src:
                self.host_counts[src] += 1
            if dst:
                self.host_counts[dst] += 1
            if src and dst:
                hosts = tuple(sorted((src, dst)))
                self.host_communication[(hosts[0], hosts[1])] += 1
                key = (src, dst, summary["transport"], summary["source_port"] or 0,
                       summary["destination_port"] or 0)
                self.conversations[key] += 1

        return {
            "capture_file": str(self.capture_path),
            "capture_size_bytes": self.capture_path.stat().st_size,
            "total_packets": len(self.packets),
            "protocol_distribution": dict(sorted(self.protocol_distribution.items())),
            "packets": self.packets,
            "source_destinations": sorted(self.host_counts, key=lambda h: self.host_counts[h], reverse=True),
            "host_communication": [
                {"host_a": a, "host_b": b, "packet_count": count}
                for (a, b), count in self.host_communication.most_common()
            ],
            "conversations": [
                {"source_ip": k[0], "destination_ip": k[1], "transport": k[2],
                 "source_port": k[3], "destination_port": k[4], "packet_count": v}
                for k, v in self.conversations.most_common()
            ],
        }

    @staticmethod
    def _summarize_packet(packet_number: int, packet) -> dict:
        protocols: list[str] = []
        src = dst = ""
        src_port = dst_port = None
        transport = ""
        dns_queries: list[str] = []

        if packet.haslayer(IP):
            ip = packet[IP]
            src, dst = str(ip.src), str(ip.dst)
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            src, dst = str(arp.psrc), str(arp.pdst)

        if packet.haslayer(TCP):
            protocols.append("TCP")
            transport = "TCP"
            src_port, dst_port = int(packet[TCP].sport), int(packet[TCP].dport)
        if packet.haslayer(UDP):
            protocols.append("UDP")
            transport = "UDP"
            src_port, dst_port = int(packet[UDP].sport), int(packet[UDP].dport)
        if packet.haslayer(ICMP):
            protocols.append("ICMP")
        if packet.haslayer(DNS):
            protocols.append("DNS")
            if packet[DNS].qr == 0:
                try:
                    for query_index in range(packet[DNS].qdcount or 0):
                        query = packet[DNS].qd
                        if query is not None:
                            qname = query.qname
                            dns_queries.append(qname.decode("ascii", errors="replace").rstrip("."))
                            break
                except Exception:
                    dns_queries = []
        if packet.haslayer(ARP):
            protocols.append("ARP")

        payload = b""
        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
        data = payload[:65536]
        text = data.decode("latin-1", errors="replace")

        is_http = (src_port in (80, 8080, 8000, 8888) or dst_port in (80, 8080, 8000, 8888)
                   or text.startswith(("GET ", "POST ", "HEAD ", "PUT ", "HTTP/")))
        if is_http:
            protocols.append("HTTP")

        if src_port == 21 or dst_port == 21:
            protocols.append("FTP")
        if src_port in (23, 2323) or dst_port in (23, 2323):
            protocols.append("TELNET")

        return {
            "packet_number": packet_number,
            "timestamp": timestamp(float(packet.time)),
            "epoch": float(packet.time),
            "source_ip": src,
            "destination_ip": dst,
            "source_port": src_port,
            "destination_port": dst_port,
            "transport": transport,
            "protocols": list(dict.fromkeys(protocols)) or ["OTHER"],
            "payload": data,
            "tcp_flags": str(packet[TCP].flags) if packet.haslayer(TCP) else "",
            "tcp_seq": int(packet[TCP].seq) if packet.haslayer(TCP) else None,
            "tcp_ack": int(packet[TCP].ack) if packet.haslayer(TCP) else None,
            "arp_psrc": str(packet[ARP].psrc) if packet.haslayer(ARP) else "",
            "arp_pdst": str(packet[ARP].pdst) if packet.haslayer(ARP) else "",
            "arp_hwsrc": str(packet[ARP].hwsrc) if packet.haslayer(ARP) else "",
            "arp_op": int(packet[ARP].op) if packet.haslayer(ARP) else None,
            "dns_queries": dns_queries,
        }
