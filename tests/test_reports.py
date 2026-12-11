import tempfile
import unittest
from pathlib import Path

from report_generator import ReportGenerator


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "project_title": "Test Report",
            "generated_at": "2026-12-09T00:00:00+00:00",
            "capture_sha256": "not-a-real-hash",
            "packet_analysis": {
                "capture_file": "empty.pcap", "capture_size_bytes": 24,
                "total_packets": 0, "source_destinations": [],
                "protocol_distribution": {}, "packets": [],
            },
            "credentials": [], "attacks": {
                "port_scanning": [], "arp_spoofing": [],
                "dns_anomalies": [], "tcp_anomalies": [],
            }, "findings": [], "extracted_files": [], "timeline": [],
            "conclusion": {"text": "No evidence meeting configured thresholds.", "recommendations": []},
        }

    def test_empty_report_json_csv_and_pdf(self):
        with tempfile.TemporaryDirectory() as directory:
            generator = ReportGenerator(directory)
            json_path = generator.write_json(self.report)
            csv_path = generator.write_csv(self.report["packet_analysis"], [])
            pdf_path = generator.write_pdf(self.report)
            self.assertTrue(json_path.exists())
            self.assertTrue(csv_path.exists())
            self.assertGreater(pdf_path.stat().st_size, 1000)

    def test_missing_value_format(self):
        self.assertEqual(ReportGenerator.value(None), "Not Available")
        self.assertEqual(ReportGenerator.value(""), "Not Available")


if __name__ == "__main__":
    unittest.main()
