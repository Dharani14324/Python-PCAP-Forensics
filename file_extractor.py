"""Best-effort HTTP object extraction from packet payloads."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import unquote

from utils import safe_filename, sha256_bytes, unique_output_path


class HTTPFileExtractor:
    def __init__(self, output_dir: str | Path, max_size: int = 50 * 1024 * 1024) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.max_size = max_size

    def extract(self, packets: list[dict]) -> list[dict]:
        extracted: list[dict] = []
        for packet in packets:
            payload = packet.get("payload", b"")
            if not payload:
                continue
            text = payload.decode("latin-1", errors="replace")
            if text.startswith("HTTP/"):
                header_blob, separator, body = text.partition("\r\n\r\n")
                if not separator:
                    header_blob, separator, body = text.partition("\n\n")
                if not separator:
                    continue
                headers = self._parse_headers(header_blob)
                content_type = headers.get("content-type", "")
                filename = headers.get("content-disposition", "")
                requested_name = ""
                disposition_match = __import__("re").search(r'filename\*=UTF-8\'\'([^;]+)|filename="([^"]+)"|filename=([^;]+)', filename, __import__("re").I)
                if disposition_match:
                    requested_name = next((x for x in disposition_match.groups() if x), "")
                    requested_name = unquote(requested_name)

                body_bytes = body.encode("latin-1", errors="replace")
                if headers.get("transfer-encoding", "").lower() == "chunked":
                    body_bytes = self._decode_chunked(body_bytes)
                if not body_bytes or len(body_bytes) > self.max_size:
                    continue

                if not requested_name:
                    extension = self._extension(content_type)
                    requested_name = f"http_object_{packet['packet_number']}{extension}"
                output = unique_output_path(self.output_dir, safe_filename(requested_name))
                output.write_bytes(body_bytes)
                extracted.append({
                    "filename": output.name,
                    "saved_path": str(output),
                    "size_bytes": len(body_bytes),
                    "sha256": sha256_bytes(body_bytes),
                    "content_type": content_type,
                    "packet_number": packet["packet_number"],
                    "timestamp": packet["timestamp"],
                    "source_ip": packet["source_ip"],
                    "destination_ip": packet["destination_ip"],
                })
        return extracted

    @staticmethod
    def _parse_headers(header_blob: str) -> dict[str, str]:
        headers = {}
        for line in header_blob.splitlines()[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        return headers

    @staticmethod
    def _decode_chunked(data: bytes) -> bytes:
        result = bytearray()
        position = 0
        while position < len(data):
            line_end = data.find(b"\r\n", position)
            if line_end < 0:
                break
            try:
                size = int(data[position:line_end].split(b";", 1)[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            position = line_end + 2
            result.extend(data[position:position + size])
            position += size
            if data[position:position + 2] == b"\r\n":
                position += 2
        return bytes(result)

    @staticmethod
    def _extension(content_type: str) -> str:
        mapping = {
            "text/html": ".html", "text/plain": ".txt", "application/pdf": ".pdf",
            "application/zip": ".zip", "image/png": ".png", "image/jpeg": ".jpg",
            "application/javascript": ".js", "application/json": ".json",
        }
        for mime, extension in mapping.items():
            if content_type.startswith(mime):
                return extension
        return ".bin"
