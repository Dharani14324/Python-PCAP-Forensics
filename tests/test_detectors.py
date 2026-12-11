import unittest

from attack_detector import AttackDetector
from config import AnalysisConfig
from credential_detector import CredentialDetector
from utils import safe_filename, shannon_entropy


class DetectorTests(unittest.TestCase):
    def test_http_basic_decodes_and_masks(self):
        packet = {
            "payload": b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\n\r\n",
            "source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
            "timestamp": "2026-01-01T00:00:00+00:00", "packet_number": 1,
        }
        finding = CredentialDetector().detect([packet])[0]
        self.assertEqual(finding["protocol"], "HTTP Basic")
        self.assertEqual(finding["username"], "user")
        self.assertEqual(finding["password_masked"], "[REDACTED]")
        self.assertEqual(finding["password_disclosed"], False)
        self.assertNotIn("password", finding["password_masked"])

    def test_port_scan_requires_thresholds(self):
        config = AnalysisConfig(port_scan_port_threshold=3, port_scan_attempt_threshold=4)
        packets = [{"source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
                    "tcp_flags": "S", "destination_port": port,
                    "packet_number": index} for index, port in enumerate((22, 80, 443, 8080), 1)]
        findings = AttackDetector(config).detect_port_scans(packets)
        self.assertEqual(len(findings), 1)

    def test_arp_conflict_is_indicator_only(self):
        packets = [
            {"arp_psrc": "192.0.2.1", "arp_hwsrc": "00:11:22:33:44:55", "arp_op": 2, "packet_number": 1},
            {"arp_psrc": "192.0.2.1", "arp_hwsrc": "AA:BB:CC:DD:EE:FF", "arp_op": 2, "packet_number": 2},
        ]
        findings = AttackDetector().detect_arp_spoofing(packets)
        self.assertEqual(len(findings), 1)
        self.assertIn("Suspicious", findings[0]["classification"])

    def test_safe_filename_blocks_traversal(self):
        self.assertEqual(safe_filename("../../secret.txt"), "secret.txt")
        self.assertEqual(safe_filename(".."), "http_object.bin")

    def test_entropy_is_numeric(self):
        self.assertGreater(shannon_entropy("A1b2C3d4E5f6g7"), 0)

    def test_ftp_credential_is_masked(self):
        packets = [
            {"payload": b"USER demo-user\r\n", "source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
             "timestamp": "2026-01-01T00:00:00+00:00", "packet_number": 1},
            {"payload": b"PASS dummy-secret\r\n", "source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
             "timestamp": "2026-01-01T00:00:01+00:00", "packet_number": 2},
        ]
        finding = CredentialDetector().detect(packets)[0]
        self.assertEqual(finding["protocol"], "FTP")
        self.assertFalse(finding["password_disclosed"])
        self.assertEqual(finding["password_masked"], "[REDACTED]")
        self.assertEqual(finding["username"], "demo-user")

    def test_telnet_prompt_is_low_confidence_indicator(self):
        packet = {"payload": b"Password:", "source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
                  "timestamp": "2026-01-01T00:00:00+00:00", "packet_number": 3}
        finding = CredentialDetector().detect([packet])[0]
        self.assertEqual(finding["protocol"], "TELNET")
        self.assertEqual(finding["confidence"], "Low")

    def test_tcp_repeated_sequence_detection(self):
        packets = [{"source_ip": "192.0.2.10", "destination_ip": "192.0.2.20",
                    "transport": "TCP", "source_port": 50000, "destination_port": 443,
                    "tcp_seq": 12345, "timestamp": "2026-01-01T00:00:00+00:00", "packet_number": i}
                   for i in range(1, 4)]
        findings = AttackDetector().detect_tcp_anomalies(packets)
        self.assertEqual(len(findings), 1)

    def test_dns_suspicious_tld_detection(self):
        packet = {"dns_queries": ["test.example.xyz"], "source_ip": "192.0.2.10",
                  "destination_ip": "192.0.2.20", "packet_number": 7,
                  "timestamp": "2026-01-01T00:00:00+00:00"}
        findings = AttackDetector().detect_dns_anomalies([packet])
        self.assertEqual(len(findings), 1)

    def test_empty_detection_results(self):
        detector = AttackDetector()
        self.assertEqual(detector.detect_port_scans([]), [])
        self.assertEqual(detector.detect_arp_spoofing([]), [])
        self.assertEqual(detector.detect_dns_anomalies([]), [])
        self.assertEqual(detector.detect_tcp_anomalies([]), [])


if __name__ == "__main__":
    unittest.main()
