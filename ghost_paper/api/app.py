"""FastAPI endpoints and web portal for GHOST PAPER AI Leak Detection & Offline System."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Optional

from fastapi import Cookie, FastAPI, File, Form, Header, HTTPException, Response, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sentence_transformers import util

from ghost_paper.leak_detection import (
    LeakDetector,
    LeakInvestigationReport,
    ReferenceQuestion,
    SuspectQuestion,
    ThresholdConfig,
    render_report_html,
    render_report_markdown,
)
from ghost_paper.offline_system import (
    EncryptedPackage,
    OfflinePackageValidator,
    OfflinePackager,
    QuestionPaper,
    SecureDistributionPipeline,
    SignedAuthToken,
    ValidationResult,
    generate_aes256_key,
    generate_ed25519_keypair,
    trace_watermarks,
    watermark_text,
)

_INDEX_HTML = Path(__file__).parent / "static" / "index.html"
_INDEX_HTML_CACHE: Optional[str] = None
_PIPELINE = SecureDistributionPipeline()


def _warmup_ai_model() -> None:
    """Preload sentence-transformers/all-MiniLM-L6-v2 in background."""
    try:
        LeakDetector()._get_encoder()
    except Exception:
        pass


@asynccontextmanager
async def _lifespan(_: FastAPI):
    threading.Thread(target=_warmup_ai_model, daemon=True).start()
    yield


app = FastAPI(
    title="GHOST PAPER API",
    version="0.1.0",
    description="AI Leak Detection and Offline Encrypted Question-Paper System",
    lifespan=_lifespan,
)
_SESSION_SECRET = secrets.token_bytes(32)
_DETECT_API_KEY = secrets.token_urlsafe(24)
_SESSION_COOKIE = "ghost_paper_session"
_CENTRE_USERS: dict[str, str] = {"shop1": "CENTRE-01", "shop2": "CENTRE-02"}


def _hash_secret(secret: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"{salt.hex()}:{digest.hex()}"


def _verify_secret(secret: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split(":", 1)
    digest = hashlib.scrypt(secret.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=16384, r=8, p=1)
    return hmac.compare_digest(digest.hex(), digest_hex)


_USERS: dict[str, dict[str, Optional[str]]] = {
    "sender": {
        "password_hash": _hash_secret(os.environ.get("GHOST_SENDER_PASS", "sender123")),
        "role": "sender",
        "centre_id": None,
    },
    "shop1": {
        "password_hash": _hash_secret(os.environ.get("GHOST_SHOP1_PASS", "shop1123")),
        "role": "centre",
        "centre_id": "CENTRE-01",
    },
    "shop2": {
        "password_hash": _hash_secret(os.environ.get("GHOST_SHOP2_PASS", "shop2123")),
        "role": "centre",
        "centre_id": "CENTRE-02",
    },
}

# Zero-plaintext leak-check index: stores only embeddings + salted hashes, never raw questions.
_ZERO_PLAINTEXT_INDEX: dict[str, object] = {}


def _sign_session(username: str) -> str:
    sig = hmac.new(_SESSION_SECRET, username.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{username}.{sig}"


def _verify_session(token: Optional[str]) -> Optional[dict[str, Optional[str]]]:
    if not token or "." not in token:
        return None
    username, sig = token.rsplit(".", 1)
    expected = hmac.new(_SESSION_SECRET, username.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected) or username not in _USERS:
        return None
    u = _USERS[username]
    return {"authenticated": True, "username": username, "role": u["role"], "centre_id": u["centre_id"]}


def _clean_line(text: str) -> str:
    return re.sub(r"[\W_]+", " ", text.lower()).strip()


def _non_empty_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def _index_zero_plaintext(real_paper_text: str) -> int:
    questions = _non_empty_lines(real_paper_text)
    if not questions:
        raise ValueError("Real paper must contain at least one non-empty question line.")
    cleaned = [_clean_line(q) for q in questions]
    model = LeakDetector()._get_encoder()
    vectors = model.encode(cleaned, convert_to_tensor=True)
    hashes = [_hash_secret(q) for q in cleaned]
    _ZERO_PLAINTEXT_INDEX.clear()
    _ZERO_PLAINTEXT_INDEX.update(
        {
            "vectors": vectors,
            "exact_hashes": hashes,
            "question_count": len(questions),
            "indexed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    )
    return len(questions)


class KeyGenResponse(BaseModel):
    authority_private_key_b64: str
    authority_public_key_b64: str
    aes_key_b64: str


class CreatePackageRequest(BaseModel):
    authority_private_key_b64: str
    aes_key_b64: str
    centre_id: str = Field(..., min_length=1)
    paper: QuestionPaper
    ttl_minutes: int = Field(default=180, gt=0)
    allowed_window_start: Optional[datetime] = None
    allowed_window_end: Optional[datetime] = None


class CreatePackageResponse(BaseModel):
    package: EncryptedPackage
    token: SignedAuthToken


class ValidatePackageRequest(BaseModel):
    authority_public_key_b64: str
    aes_key_b64: str
    expected_centre_id: str = Field(..., min_length=1)
    expected_exam_id: Optional[str] = None
    package: EncryptedPackage
    token: SignedAuthToken
    require_package_signature: bool = True


@app.get("/", response_class=HTMLResponse)
def web_portal() -> HTMLResponse:
    """Serve the GHOST PAPER web portal (cached in memory)."""
    global _INDEX_HTML_CACHE
    if _INDEX_HTML_CACHE is None:
        _INDEX_HTML_CACHE = _INDEX_HTML.read_text(encoding="utf-8")
    return HTMLResponse(content=_INDEX_HTML_CACHE)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "module": "ghost_paper"}


@app.post("/api/offline/keys", response_model=KeyGenResponse)
def generate_keys() -> KeyGenResponse:
    """Generate an Ed25519 authority keypair and an AES-256 content key."""
    priv, pub = generate_ed25519_keypair()
    aes_key = generate_aes256_key()
    return KeyGenResponse(
        authority_private_key_b64=priv,
        authority_public_key_b64=pub,
        aes_key_b64=aes_key,
    )


@app.post("/api/offline/package", response_model=CreatePackageResponse)
def create_offline_package(req: CreatePackageRequest) -> CreatePackageResponse:
    """Encrypt a question paper and issue a signed centre authorization token."""
    try:
        packager = OfflinePackager(req.authority_private_key_b64)
        package = packager.create_encrypted_package(
            paper=req.paper,
            centre_id=req.centre_id,
            aes_key_b64=req.aes_key_b64,
        )
        token = packager.issue_auth_token(
            exam_id=req.paper.exam_id,
            centre_id=req.centre_id,
            ttl_minutes=req.ttl_minutes,
            package_sha256=package.package_sha256,
            allowed_window_start=req.allowed_window_start,
            allowed_window_end=req.allowed_window_end,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return CreatePackageResponse(package=package, token=token)


@app.post("/api/offline/validate", response_model=ValidationResult)
def validate_offline_package(req: ValidatePackageRequest) -> ValidationResult:
    """Validate a signed authorization token, centre ID, and decrypt the package."""
    validator = OfflinePackageValidator(
        authority_public_key_b64=req.authority_public_key_b64,
        require_package_signature=req.require_package_signature,
    )
    return validator.validate_and_decrypt(
        package=req.package,
        token=req.token,
        expected_centre_id=req.expected_centre_id,
        aes_key_b64=req.aes_key_b64,
        expected_exam_id=req.expected_exam_id,
    )


class LeakDetectRequest(BaseModel):
    exam_id: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    centre_id: Optional[str] = None
    reference_questions: list[ReferenceQuestion] = Field(..., min_length=1)
    suspect_questions: list[SuspectQuestion] = Field(..., min_length=1)
    thresholds: Optional[ThresholdConfig] = None
    top_k: int = Field(default=3, ge=1, le=10)
    include_formatted_reports: bool = True


class LeakDetectFromPackageRequest(BaseModel):
    authority_public_key_b64: str
    aes_key_b64: str
    expected_centre_id: str = Field(..., min_length=1)
    package: EncryptedPackage
    token: SignedAuthToken
    suspect_questions: list[SuspectQuestion] = Field(..., min_length=1)
    thresholds: Optional[ThresholdConfig] = None
    top_k: int = Field(default=3, ge=1, le=10)
    include_formatted_reports: bool = True


class LeakDetectResponse(BaseModel):
    report: LeakInvestigationReport
    markdown_report: Optional[str] = None
    html_report: Optional[str] = None


@app.post("/api/leak-detect", response_model=LeakDetectResponse)
def detect_leaks(req: LeakDetectRequest) -> LeakDetectResponse:
    """Detect exact and paraphrased leaked questions using all-MiniLM-L6-v2."""
    detector = LeakDetector()
    report = detector.detect(
        reference_questions=req.reference_questions,
        suspect_questions=req.suspect_questions,
        exam_id=req.exam_id,
        subject=req.subject,
        thresholds=req.thresholds,
        centre_id=req.centre_id,
        top_k=req.top_k,
    )
    return LeakDetectResponse(
        report=report,
        markdown_report=render_report_markdown(report) if req.include_formatted_reports else None,
        html_report=render_report_html(report) if req.include_formatted_reports else None,
    )


@app.post("/api/leak-detect/package", response_model=LeakDetectResponse)
def detect_leaks_from_package(req: LeakDetectFromPackageRequest) -> LeakDetectResponse:
    """Validate and decrypt an offline .ghostpkg package, then run leak detection."""
    detector = LeakDetector()
    try:
        report = detector.detect_from_encrypted_package(
            package=req.package,
            token=req.token,
            expected_centre_id=req.expected_centre_id,
            aes_key_b64=req.aes_key_b64,
            authority_public_key_b64=req.authority_public_key_b64,
            suspect_questions=req.suspect_questions,
            thresholds=req.thresholds,
            top_k=req.top_k,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return LeakDetectResponse(
        report=report,
        markdown_report=render_report_markdown(report) if req.include_formatted_reports else None,
        html_report=render_report_html(report) if req.include_formatted_reports else None,
    )


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class QuickDetectRequest(BaseModel):
    text: str = Field(default="")


@app.post("/api/auth/login")
def auth_login(req: LoginRequest, response: Response) -> dict:
    """Authenticate as sender or a print centre (shop1/shop2) with SameSite=Strict cookie."""
    user = _USERS.get(req.username)
    if not user or not _verify_secret(req.password, str(user["password_hash"])):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    response.set_cookie(
        key=_SESSION_COOKIE,
        value=_sign_session(req.username),
        httponly=True,
        samesite="strict",
        path="/",
    )
    return {
        "authenticated": True,
        "username": req.username,
        "role": user["role"],
        "centre_id": user["centre_id"],
    }


@app.post("/api/auth/logout")
def auth_logout(response: Response) -> dict[str, bool]:
    """Clear the active session cookie."""
    response.delete_cookie(key=_SESSION_COOKIE, path="/")
    return {"authenticated": False}


@app.get("/api/auth/me")
def auth_me(ghost_paper_session: Optional[str] = Cookie(default=None)) -> dict:
    """Return the currently authenticated user, or unauthenticated demo status."""
    session_user = _verify_session(ghost_paper_session)
    if not session_user:
        return {"authenticated": False, "username": None, "role": "demo", "centre_id": None}
    return session_user


@app.get("/api/auth/api-key")
def auth_api_key(ghost_paper_session: Optional[str] = Cookie(default=None)) -> dict:
    """Return the X-API-Key for /api/detect and zero-plaintext index status."""
    session_user = _verify_session(ghost_paper_session)
    if session_user and session_user["role"] == "centre":
        raise HTTPException(status_code=403, detail="Only sender or demo mode may view the detection API key.")
    return {
        "api_key": _DETECT_API_KEY,
        "indexed_questions": _ZERO_PLAINTEXT_INDEX.get("question_count", 0),
        "indexed_at": _ZERO_PLAINTEXT_INDEX.get("indexed_at"),
    }


@app.post("/api/pipeline/upload")
async def pipeline_upload_files(
    exam_id: str = Form(default="EXAM-UPLOAD-2026"),
    subject: str = Form(default="General"),
    allowed_centres: str = Form(default="CENTRE-01,CENTRE-02"),
    delay_seconds: int = Form(default=40),
    window_seconds: int = Form(default=60),
    real_file: UploadFile = File(...),
    decoy_files: list[UploadFile] = File(...),
    ghost_paper_session: Optional[str] = Cookie(default=None),
) -> dict:
    """Upload .txt real paper + decoy papers, encrypt with Shamir SSS, and index zero-plaintext vectors."""
    session_user = _verify_session(ghost_paper_session)
    if session_user and session_user["role"] != "sender":
        raise HTTPException(status_code=403, detail="Only sender may upload exam papers.")

    real_text = (await real_file.read()).decode("utf-8-sig")
    decoys = [(await f.read()).decode("utf-8-sig") for f in decoy_files]
    centres = [c.strip() for c in allowed_centres.split(",") if c.strip()] or ["CENTRE-01", "CENTRE-02"]

    try:
        status = _PIPELINE.ingest_and_encrypt(
            exam_id=exam_id,
            subject=subject,
            real_paper_text=real_text,
            decoy_papers=decoys,
            allowed_centres=centres,
            delay_seconds=max(1, delay_seconds),
            window_seconds=max(1, window_seconds),
        )
        indexed = _index_zero_plaintext(real_text)
        status["zero_plaintext_indexed_questions"] = indexed
        return status
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/detect")
def quick_detect(
    req: QuickDetectRequest,
    x_api_key: str = Header(default="", alias="X-API-Key"),
) -> dict:
    """API-key-protected leak check against zero-plaintext embeddings and salted hashes."""
    if not hmac.compare_digest(x_api_key.encode("utf-8"), _DETECT_API_KEY.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid API key")
    if not _ZERO_PLAINTEXT_INDEX:
        raise HTTPException(status_code=409, detail="No paper uploaded yet")

    model = LeakDetector()._get_encoder()
    vectors = _ZERO_PLAINTEXT_INDEX["vectors"]
    exact_hashes: list[str] = _ZERO_PLAINTEXT_INDEX["exact_hashes"]  # type: ignore[assignment]

    matches = []
    for line in _non_empty_lines(req.text)[:100]:
        cleaned = _clean_line(line)
        if not cleaned:
            continue
        scores = util.cos_sim(model.encode(cleaned, convert_to_tensor=True), vectors)[0]
        best = int(scores.argmax())
        score = float(scores[best])
        exact = _verify_secret(cleaned, exact_hashes[best])
        if exact or score >= 0.70:
            matches.append(
                {
                    "question": best + 1,
                    "score": round(score, 2),
                    "type": "exact" if exact else "likely paraphrase",
                }
            )
    return {
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "matches": matches,
        "traced_centres": trace_watermarks(req.text),
    }


class WatermarkEmbedRequest(BaseModel):
    centre_id: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)


class WatermarkTraceRequest(BaseModel):
    text: str = Field(..., min_length=1)


@app.post("/api/watermark/embed")
def embed_watermark_endpoint(req: WatermarkEmbedRequest) -> dict[str, str]:
    """Embed an invisible zero-width centre_id watermark into text."""
    return {"centre_id": req.centre_id, "watermarked_text": watermark_text(req.text, req.centre_id)}


@app.post("/api/watermark/trace")
def trace_watermark_endpoint(req: WatermarkTraceRequest) -> dict[str, list[str]]:
    """Trace any embedded zero-width centre_id watermarks in suspect text."""
    return {"traced_centres": trace_watermarks(req.text)}


class PipelineIngestRequest(BaseModel):
    exam_id: str = Field(..., min_length=1)
    subject: str = Field(default="General", min_length=1)
    real_paper_text: str = Field(..., min_length=1)
    decoy_papers: list[str] = Field(..., min_length=1)
    allowed_centres: list[str] = Field(default_factory=lambda: ["CENTRE-01", "CENTRE-02"])
    delay_seconds: int = Field(default=40, ge=1)
    window_seconds: int = Field(default=60, ge=1)


class PipelineApproveRequest(BaseModel):
    actor: str = Field(..., min_length=1)


@app.post("/api/pipeline/ingest")
def pipeline_ingest(req: PipelineIngestRequest) -> dict:
    """Ingest real + decoy papers as JSON, encrypt with Shamir SSS, and index vectors."""
    try:
        status = _PIPELINE.ingest_and_encrypt(
            exam_id=req.exam_id,
            subject=req.subject,
            real_paper_text=req.real_paper_text,
            decoy_papers=req.decoy_papers,
            allowed_centres=req.allowed_centres,
            delay_seconds=req.delay_seconds,
            window_seconds=req.window_seconds,
        )
        status["zero_plaintext_indexed_questions"] = _index_zero_plaintext(req.real_paper_text)
        return status
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/pipeline/approve")
def pipeline_approve(req: PipelineApproveRequest) -> dict:
    """Record a dual-admin approval from 'sender' or an allowed centre_id."""
    try:
        return _PIPELINE.approve(actor=req.actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/pipeline/unlock/{centre_id}")
def pipeline_unlock(centre_id: str) -> dict:
    """Unlock and decrypt the real paper for an authorized centre once time-lock expires."""
    try:
        return _PIPELINE.unlock_for_centre(centre_id=centre_id)
    except PermissionError as exc:
        raise HTTPException(status_code=423, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/pipeline/cancel")
def pipeline_cancel() -> dict:
    """Cancel an active countdown before release_at."""
    try:
        return _PIPELINE.cancel()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/pipeline/status")
def pipeline_status() -> dict:
    """Return current distribution pipeline status."""
    return _PIPELINE.get_status()
