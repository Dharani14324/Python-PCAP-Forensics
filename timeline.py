"""Chronological, evidence-linked investigation timeline."""
from __future__ import annotations


class TimelineBuilder:
    def build(self, packets: list[dict], credentials: list[dict], attacks: dict,
              extracted: list[dict]) -> list[dict]:
        timeline: list[dict] = []

        packet_map = {p["packet_number"]: p for p in packets}
        for packet in packets:
            protocols = ",".join(packet["protocols"])
            timeline.append({
                "timestamp": packet["timestamp"], "epoch": packet["epoch"],
                "source_ip": packet["source_ip"], "destination_ip": packet["destination_ip"],
                "protocol": protocols, "event_description": "Packet observed",
                "category": "Traffic", "packet_number": packet["packet_number"],
                "severity": "Info",
            })

        for item in credentials:
            timeline.append({
                "timestamp": item["timestamp"], "source_ip": item["source_ip"],
                "destination_ip": item["destination_ip"], "protocol": item["protocol"],
                "event_description": f"Cleartext credential indicator observed ({item['protocol']})",
                "category": "Credential Exposure", "packet_number": item["packet_number"],
                "severity": item["severity"], "epoch": self._epoch(packet_map, item["packet_number"]),
            })

        category_map = {
            "port_scanning": "Port Scan",
            "arp_spoofing": "ARP Spoofing Indicator",
            "dns_anomalies": "DNS Anomaly",
            "tcp_anomalies": "TCP Anomaly",
        }
        for attack_type, items in attacks.items():
            for item in items:
                packet_numbers = item.get("packet_numbers", [])
                packet = (packet_numbers[0] if packet_numbers else
                          item.get("first_packet", item.get("packet_number", 0)))
                packet_record = packet_map.get(packet, {})
                timeline.append({
                    "timestamp": packet_record.get("timestamp", ""),
                    "epoch": packet_record.get("epoch", 0.0),
                    "source_ip": item.get("source_ip", item.get("ip_address", "")),
                    "destination_ip": item.get("destination_ip", ""),
                    "protocol": "TCP" if attack_type in ("port_scanning", "tcp_anomalies") else
                                ("ARP" if attack_type == "arp_spoofing" else "DNS"),
                    "event_description": item["evidence"],
                    "category": category_map[attack_type],
                    "packet_number": packet if packet is not None else 0,
                    "severity": item.get("severity", "Medium"),
                })

        for item in extracted:
            packet_record = packet_map.get(item["packet_number"], {})
            timeline.append({
                "timestamp": item["timestamp"], "epoch": item.get("epoch", packet_record.get("epoch", 0.0)),
                "source_ip": item["source_ip"], "destination_ip": item["destination_ip"],
                "protocol": "HTTP", "event_description": f"HTTP object extracted: {item['filename']}",
                "category": "File Extraction", "packet_number": item["packet_number"],
                "severity": "Info",
            })

        return sorted(timeline, key=lambda event: (event.get("epoch") or 0, event.get("packet_number") or 0))

    @staticmethod
    def _epoch(packet_map: dict, packet_number: int) -> float:
        return packet_map.get(packet_number, {}).get("epoch", 0.0)
