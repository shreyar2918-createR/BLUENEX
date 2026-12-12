"""Zero-width Unicode centre watermarking and non-destructive integrity verification."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock

from app.core.database import get_db

_ZERO = "\u200b"  # Zero-width space -> bit 0
_ONE = "\u200c"  # Zero-width non-joiner -> bit 1
_EDGE = "\u2060"  # Word joiner -> frame delimiter
_WATERMARK_RE = re.compile(f"{_EDGE}([{_ZERO}{_ONE}]+){_EDGE}")


def watermark_text(text: str, centre_id: str) -> str:
    """Embed an invisible zero-width centre_id watermark at the end of each non-empty line."""
    if not centre_id or not centre_id.strip():
        raise ValueError("centre_id must not be empty.")
    bits = "".join(f"{byte:08b}" for byte in centre_id.strip().encode("utf-8"))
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
    """Remove zero-width watermark sequences from text while preserving original content."""
    return _WATERMARK_RE.sub("", text)


@dataclass(frozen=True)
class WatermarkedCentreVariant:
    paper_id: str
    centre_id: str
    original_sha256: str
    variant_sha256: str
    watermarked_text: str
    created_at_utc: datetime


class PaperWatermarkStore:
    """Stores per-centre zero-width watermarked variants without mutating original documents."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._variants: dict[tuple[str, str], WatermarkedCentreVariant] = {}

    def embed_for_centres(
        self,
        *,
        paper_id: str,
        canonical_lines: list[str],
        original_sha256: str,
        centre_ids: list[str],
    ) -> tuple[str, list[WatermarkedCentreVariant]]:
        original_text = "\n".join(line.strip() for line in canonical_lines if line.strip())
        if not original_text:
            raise ValueError("Cannot watermark an empty paper.")

        variants: list[WatermarkedCentreVariant] = []
        now = datetime.now(timezone.utc)
        for centre_id in dict.fromkeys(c.strip() for c in centre_ids if c.strip()):
            wm_text = watermark_text(original_text, centre_id)
            if strip_watermarks(wm_text) != original_text:
                raise RuntimeError("Watermark integrity check failed: stripped text diverged from original.")
            variant_sha256 = hashlib.sha256(wm_text.encode("utf-8")).hexdigest()
            variant = WatermarkedCentreVariant(
                paper_id=paper_id,
                centre_id=centre_id,
                original_sha256=original_sha256,
                variant_sha256=variant_sha256,
                watermarked_text=wm_text,
                created_at_utc=now,
            )
            with self._lock:
                self._variants[(paper_id, centre_id)] = variant
            get_db().save_item(
                "watermarked_variants",
                f"{paper_id}:{centre_id}",
                {
                    "paper_id": variant.paper_id,
                    "centre_id": variant.centre_id,
                    "original_sha256": variant.original_sha256,
                    "variant_sha256": variant.variant_sha256,
                    "watermarked_text": variant.watermarked_text,
                    "created_at_utc": variant.created_at_utc.isoformat(),
                },
                encrypt_at_rest=True,
            )
            variants.append(variant)

        sealed_digest = hashlib.sha256(
            json.dumps(
                {
                    "paper_id": paper_id,
                    "original_sha256": original_sha256,
                    "variant_hashes": {v.centre_id: v.variant_sha256 for v in variants},
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return sealed_digest, variants

    def get_variant(self, paper_id: str, centre_id: str) -> WatermarkedCentreVariant | None:
        with self._lock:
            return self._variants.get((paper_id, centre_id))

    def list_variants_for_paper(self, paper_id: str) -> list[WatermarkedCentreVariant]:
        with self._lock:
            return [v for (pid, _), v in self._variants.items() if pid == paper_id]

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("watermarked_variants")
        with self._lock:
            self._variants.clear()
            for _, data in rows:
                v = WatermarkedCentreVariant(
                    paper_id=data["paper_id"],
                    centre_id=data["centre_id"],
                    original_sha256=data["original_sha256"],
                    variant_sha256=data["variant_sha256"],
                    watermarked_text=data["watermarked_text"],
                    created_at_utc=datetime.fromisoformat(data["created_at_utc"]),
                )
                self._variants[(v.paper_id, v.centre_id)] = v

    def reset_for_tests(self) -> None:
        with self._lock:
            self._variants.clear()
        get_db().clear_namespace("watermarked_variants")


_watermark_store = PaperWatermarkStore()


def get_watermark_store() -> PaperWatermarkStore:
    return _watermark_store
