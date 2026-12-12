"""Time-window, revocation, and centre binding validation for offline releases."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from app.modules.offline.bundle_builder import OfflineBundleRecord

ValidityCode = Literal[
    "valid",
    "expired",
    "not_yet_valid",
    "invalid_signature",
    "wrong_centre",
    "revoked",
]


def check_release_window_and_state(
    record: OfflineBundleRecord | None,
    *,
    requested_centre_id: str,
    now: datetime | None = None,
) -> tuple[bool, ValidityCode, str]:
    current = now or datetime.now(timezone.utc)
    if record is None:
        return False, "invalid_signature", "Unknown offline bundle_id."
    if record.revoked:
        return False, "revoked", f"Bundle '{record.bundle_id}' has been revoked."
    if record.centre_id != requested_centre_id:
        return False, "wrong_centre", f"Bundle '{record.bundle_id}' belongs to a different centre."

    vf = int(record.valid_from_utc.timestamp())
    vu = int(record.valid_until_utc.timestamp())
    now_ts = int(current.timestamp())
    if now_ts < vf:
        return False, "not_yet_valid", "Offline authorization release window has not opened."
    if now_ts > vu:
        return False, "expired", "Offline authorization release window has expired."

    return True, "valid", "Release window and centre binding verified."
