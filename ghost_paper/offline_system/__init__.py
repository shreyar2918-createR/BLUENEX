"""Offline encrypted question-paper packaging and validation system."""

from .crypto_utils import generate_aes256_key, generate_ed25519_keypair
from .models import (
    AuthTokenPayload,
    EncryptedPackage,
    Question,
    QuestionPaper,
    SignedAuthToken,
    ValidationResult,
    ValidationStatus,
)
from .packager import OfflinePackager
from .pipeline import SecureDistributionPipeline
from .shamir import combine_aes256_shares, combine_shares, split_aes256_key, split_secret
from .validator import OfflinePackageValidator
from .watermark import strip_watermarks, trace_watermarks, watermark_text

__all__ = [
    "AuthTokenPayload",
    "EncryptedPackage",
    "OfflinePackageValidator",
    "OfflinePackager",
    "Question",
    "QuestionPaper",
    "SecureDistributionPipeline",
    "SignedAuthToken",
    "ValidationResult",
    "ValidationStatus",
    "combine_aes256_shares",
    "combine_shares",
    "generate_aes256_key",
    "generate_ed25519_keypair",
    "split_aes256_key",
    "split_secret",
    "strip_watermarks",
    "trace_watermarks",
    "watermark_text",
]
