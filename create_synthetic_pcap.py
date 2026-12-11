"""Create a local dummy PCAPNG for testing only; contains no real credentials or traffic."""
from pathlib import Path

from scapy.all import ARP, Ether, DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap


output = Path(__file__).parent / "captures" / "synthetic_findings.pcapng"
packets = []

packets.append(Ether()/ARP(op=2, psrc="192.0.2.1", pdst="192.0.2.20", hwsrc="00:11:22:33:44:55", hwdst="ff:ff:ff:ff:ff:ff"))
packets.append(Ether()/ARP(op=2, psrc="192.0.2.1", pdst="192.0.2.20", hwsrc="aa:bb:cc:dd:ee:ff", hwdst="ff:ff:ff:ff:ff:ff"))

packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=50000, dport=21, flags="PA")/Raw(b"USER dummy-user\r\n"))
packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=50000, dport=21, flags="PA")/Raw(b"PASS dummy-secret\r\n"))
packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=50001, dport=80, flags="PA")/
               Raw(b"GET /private HTTP/1.1\r\nHost: 192.0.2.20\r\nAuthorization: Basic ZHVtbXktdXNlcjpkdW1teS1wYXNz\r\n\r\n"))
packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=50002, dport=23, flags="PA")/Raw(b"Password:"))

for port in (21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 8080):
    packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.99")/TCP(sport=51000 + port % 100, dport=port, flags="S", seq=1000 + port))

packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/UDP(sport=53000, dport=53)/DNS(rd=1, qd=DNSQR(qname="test.example.xyz")))

for packet_number in range(3):
    packets.append(Ether()/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=52000, dport=443, flags="PA", seq=424242)/Raw(b"dummy retransmission"))

wrpcap(str(output), packets)
print(output)
