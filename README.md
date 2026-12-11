# Python-PCAP-Forensics

PCAP Forensics is a local Python cybersecurity tool that analyzes `.pcap` and `.pcapng` captures to identify cleartext credential indicators, port scans, ARP anomalies, DNS suspicious activity, TCP anomalies and HTTP-extracted objects.

## Installation

Python 3.10 or newer is recommended.

```powershell
cd PCAP_Forensics
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Optional Wireshark/TShark integration is not required for core analysis. Scapy performs the default packet parsing.

## Usage

```powershell
python main.py -f captures\synthetic_test.pcapng
python main.py -f captures\pcap_forensics_5000_synthetic.pcapng --output reports --extract-dir extracted_files --format all --verbose
python main.py -f captures\sample.pcap --format pdf
python main.py -f captures\sample.pcap --format json
python main.py --help
```

## Generated Reports

- `investigation_report.pdf`
- `investigation_report.json`
- `packet_event_summary.csv`
- `finding_summary.csv`
- `extracted_file_hashes.csv`

The PDF contains a cover page, executive summary, network traffic analysis, credential findings, severity-separated findings, extracted files, timeline, recommendations and conclusion. Missing values are displayed as `Not Available`.

Passwords are not disclosed in reports. Credential usernames may be displayed as evidence, while password values are replaced with `[REDACTED]`.

## Detection Behavior

- FTP: recognizes `USER` and `PASS` cleartext commands.
- Telnet: records login prompt evidence without guessing credentials.
- HTTP: recognizes Authorization headers and decodes HTTP Basic values only for evidence.
- Port scan: requires configurable SYN attempts across configurable unique ports.
- ARP: reports conflicting IP-to-MAC mappings as indicators, not confirmed spoofing.
- DNS: uses transparent length, label length, entropy and suspicious-TLD rules.
- TCP: identifies repeated sequence-number observations.
- HTTP extraction: sanitizes filenames, prevents traversal and writes duplicate-name variants.

## Resource Controls

Use `--max-packets N` to limit packet processing. HTTP object extraction is capped at 50 MiB per object. Extracted files are never executed.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Use only authorized capture files. Report conclusions must be validated with endpoint, authentication and system telemetry.
