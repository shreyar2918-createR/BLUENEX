"""Zero-width Unicode centre watermarking and forensic extraction."""

from __future__ import annotations

import re

_ZERO = "\u200b"  # Zero-width space -> bit 0
_ONE = "\u200c"   # Zero-width non-joiner -> bit 1
_EDGE = "\u2060"  # Word joiner -> frame delimiter
_WATERMARK_RE = re.compile(f"{_EDGE}([{_ZERO}{_ONE}]+){_EDGE}")


def watermark_text(text: str, centre_id: str) -> str:
    """Embed an invisible zero-width centre_id watermark at the end of each non-empty line."""
    if not centre_id:
        raise ValueError("centre_id must not be empty.")
    bits = "".join(f"{byte:08b}" for byte in centre_id.encode("utf-8"))
    mark = _EDGE + bits.replace("0", _ZERO).replace("1", _ONE) + _EDGE

    out_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            out_lines.append(stripped + mark)
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def trace_watermarks(text: str) -> list[str]:
    """Extract and decode unique centre_ids from zero-width watermarks in text."""
    found: set[str] = set()
    for match in _WATERMARK_RE.findall(text):
        if len(match) % 8 != 0:
            continue
        bits = match.replace(_ZERO, "0").replace(_ONE, "1")
        raw = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
        decoded = raw.decode("utf-8", errors="ignore").strip()
        if decoded:
            found.add(decoded)
    return sorted(found)


def strip_watermarks(text: str) -> str:
    """Remove zero-width watermark sequences from text before semantic matching."""
    return _WATERMARK_RE.sub("", text)
