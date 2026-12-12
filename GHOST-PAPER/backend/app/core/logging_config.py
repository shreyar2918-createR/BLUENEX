from __future__ import annotations

import logging
import re

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    (
        re.compile(
            r'(["\']?(?:password|bootstrap_admin_password|secret|session_secret|token|api_key|apikey|'
            r'x-api-key|x-split-key|x-combine-key|x-verify-key|dual_boss_api_key|split_store_api_key|'
            r'combine_api_key|verify_api_key|private_key|encryption_key|dek|kek|hf_token|'
            r'admin_code|super_admin_1_password|super_admin_2_password|super_admin_1_code|'
            r'super_admin_2_code|boss_1_code|boss_2_code)["\']?\s*[=:]\s*["\']?)([^\s,;}\]]+)',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
]


def redact_sensitive_text(message: str) -> str:
    """Mask bearer tokens, keys, passwords, and secrets before logging."""
    sanitized = message
    for pattern, replacement in _REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


class SensitiveDataFilter(logging.Filter):
    """Logging filter that strips accidental secrets or tokens from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        sanitized = redact_sensitive_text(rendered)
        if sanitized != rendered:
            record.msg = sanitized
            record.args = ()
        return True


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root logger safely without leaking tokens or paper payloads."""
    logger = logging.getLogger("ghost_paper")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s [%(name)s] %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(SensitiveDataFilter())
        logger.addHandler(handler)

    logger.propagate = False
    return logger
