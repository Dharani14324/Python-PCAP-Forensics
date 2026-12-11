"""Evidence-based detection of cleartext credential exposure."""
from __future__ import annotations

import base64
import re
from typing import Iterable

from utils import mask_secret


class CredentialDetector:
    def detect(self, packets: Iterable[dict]) -> list[dict]:
        findings: list[dict] = []
        ftp_state: dict[str, dict] = {}
        seen: set[tuple[str, str, str, int]] = set()

        for packet in packets:
            payload = packet.get("payload", b"")
            if not payload:
                continue
            text = payload.decode("latin-1", errors="replace")
            src, dst = packet["source_ip"], packet["destination_ip"]
            pn = packet["packet_number"]
            ts = packet["timestamp"]

            if re.search(r"(?:^|\r?\n)USER\s+", text, re.I):
                username = re.search(r"(?:^|\r?\n)USER\s+([^\r\n]+)", text, re.I)
                if username:
                    key = f"{src}->{dst}:21"
                    ftp_state[key] = {"username": username.group(1).strip(), "packet": pn, "timestamp": ts,
                                      "source_ip": src, "destination_ip": dst}
            if re.search(r"(?:^|\r?\n)PASS\s+", text, re.I):
                password = re.search(r"(?:^|\r?\n)PASS\s+([^\r\n]+)", text, re.I)
                if password:
                    key = f"{src}->{dst}:21"
                    state = ftp_state.get(key, {})
                    key_seen = ("FTP", src, dst, pn)
                    if key_seen not in seen:
                        seen.add(key_seen)
                        findings.append(self._finding("FTP", src, dst, ts, pn,
                            state.get("username", "unknown"), password.group(1).strip(),
                            "FTP USER/PASS commands were observed in cleartext packet payload."))

            if text.lower().startswith("login:") or re.search(r"(?i)password:\s*$", text.strip().removesuffix("\r\n")):
                telnet_seen = ("TELNET", src, dst, pn)
                if telnet_seen not in seen:
                    seen.add(telnet_seen)
                    findings.append(self._finding("TELNET", src, dst, ts, pn,
                    "prompt-based value", "prompt-based value",
                    "Telnet login or password prompt text was observed; value extraction is not inferred without a verified response.",
                    confidence="Low", unmasked_username=True))

            for match in re.finditer(r"(?im)^authorization:\s*([^\r\n]+)", text):
                scheme_value = match.group(1).strip()
                parts = scheme_value.split(None, 1)
                if len(parts) != 2:
                    continue
                scheme, value = parts
                username = password = ""
                evidence = f"HTTP {scheme} Authorization header was observed."
                if scheme.lower() == "basic":
                    try:
                        decoded = base64.b64decode(value, validate=True).decode("utf-8", errors="replace")
                        username, separator, password = decoded.partition(":")
                        if not separator:
                            username, password = "unknown", ""
                    except Exception:
                        evidence += " Base64 value could not be decoded safely."
                protocol_name = "HTTP Basic" if scheme.lower() == "basic" else "HTTP"
                key_seen = (protocol_name, src, dst, pn)
                if key_seen not in seen:
                    seen.add(key_seen)
                    findings.append(self._finding(protocol_name,
                        src, dst, ts, pn, username or "unknown", password,
                        evidence, confidence="High" if scheme.lower() == "basic" else "Medium"))

        return findings

    @staticmethod
    def _finding(protocol: str, src: str, dst: str, timestamp: str, packet: int,
                 username: str, password: str, evidence: str,
                 confidence: str = "High", unmasked_username: bool = False) -> dict:
        severity = "High" if confidence == "High" else "Medium" if confidence == "Medium" else "Low"
        return {
            "protocol": protocol,
            "activity_name": f"Cleartext {protocol} credential indicator",
            "source_ip": src,
            "destination_ip": dst,
            "timestamp": timestamp,
            "packet_number": packet,
            "packet_numbers": [packet],
            "username": username if username not in ("", "prompt-based value") else ("Prompt-based value" if unmasked_username else "Not Available"),
            "password_masked": mask_secret(password),
            "password_disclosed": False,
            "evidence": evidence,
            "detection_reason": evidence,
            "confidence": confidence,
            "severity": severity,
            "recommended_action": "Rotate exposed credentials, move authentication to encrypted protocols, and investigate account activity.",
        }
