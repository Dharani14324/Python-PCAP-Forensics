"""Shared validation, formatting, masking and hashing helpers."""
from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from datetime import datetime, timezone


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("pcap_forensics")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        logger.addHandler(handler)
    return logger


def validate_capture(path: Path) -> None:
    if not path.exists():
        raise FileNotFoundError(f"Capture file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Capture path is not a file: {path}")
    if path.suffix.lower() not in {".pcap", ".pcapng"}:
        raise ValueError("Unsupported file extension; expected .pcap or .pcapng")
    if path.stat().st_size == 0:
        raise ValueError("Capture file is empty")


def timestamp(value: float) -> str:
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mask_secret(secret: str) -> str:
    """Redact a password without exposing any credential characters."""
    if not secret:
        return "Not Available"
    return "[REDACTED]"


def safe_filename(name: str, fallback: str = "http_object.bin") -> str:
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(" .")
    if not name or name in {".", ".."}:
        name = fallback
    return name[:180]


def unique_output_path(directory: Path, filename: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    candidate = directory / safe_filename(filename)
    stem, suffix = candidate.stem, candidate.suffix
    counter = 1
    while candidate.exists():
        candidate = directory / f"{stem}_{counter}{suffix}"
        counter += 1
    return candidate


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    from collections import Counter
    counts = Counter(text.lower())
    length = len(text)
    import math
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
