from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.contracts.ai_leak_contracts import (
    BankReferenceQuestionInput,
    PaperLeakageAnalyzeRequest,
)
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app, reload_all_persistent_stores
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.ai_leak.paper_leakage import (
    analyze_paper_against_bank,
    format_paper_analysis_markdown,
)
from app.modules.paper_engine.generator import generate_constrained_paper
from app.modules.paper_engine.model_loader import T5ModelLoader
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.schemas import QuestionBankEntry
from app.modules.security.audit_logger import get_security_audit_logger


def _build_30k_question_bank() -> list[QuestionBankEntry]:
    """Construct a 30,000-question structured bank: 10 topics x 3,000 Qs across 15 setters."""
    topics = [
        "Algorithms",
        "Data_Structures",
        "Operating_Systems",
        "Computer_Networks",
        "Database_Systems",
        "Cryptography",
        "Compiler_Design",
        "Distributed_Systems",
        "Software_Engineering",
        "Machine_Learning",
    ]
    difficulties: tuple[str, ...] = ("Easy", "Medium", "Hard")
    setters = [f"Setter_{i:02d}" for i in range(1, 16)]

    # 10 topics * 3 difficulties * 1,000 questions = 30,000 questions
    bank: list[QuestionBankEntry] = []
    q_idx = 0
    for t_idx, topic in enumerate(topics):
        for d_idx, diff in enumerate(difficulties):
            for n in range(1000):
                q_idx += 1
                setter = setters[(q_idx + t_idx + d_idx) % len(setters)]
                bank.append(
                    QuestionBankEntry(
                        question_id=f"BK30K-{q_idx:05d}",
                        subject="Computer Science",
                        topic=topic,
                        question=(
                            f"Evaluate {topic.lower().replace('_', ' ')} scenario item {n} "
                            f"at {diff.lower()} complexity level token_{t_idx}_{d_idx}_{n}?"
                        ),
                        option_A=f"Choice Alpha {q_idx}",
                        option_B=f"Choice Beta {q_idx}",
                        option_C=f"Choice Gamma {q_idx}",
                        option_D=f"Choice Delta {q_idx}",
                        correct_option="ABCD"[q_idx % 4],  # type: ignore[arg-type]
                        explanation=f"Confidential explanation for BK30K-{q_idx:05d}.",
                        difficulty=diff,  # type: ignore[arg-type]
                        setter_id=setter,
                    )
                )
    assert len(bank) == 30000
    return bank


def test_ciphervault_branding_and_honest_ml_fallback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("APP_NAME", raising=False)
    get_settings.cache_clear()
    settings = Settings()
    assert settings.app_name == "CIPHERVAULT API"

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Without ML packages/download enabled, model endpoint fails closed with 503 (never faked)
    loader = T5ModelLoader(Settings(enable_ml_model_download=False))
    status_obj = loader.get_status()
    assert status_obj.model_name == "Avinash250325/T5BaseQuestionGeneration"
    if not (status_obj.transformers_installed and status_obj.torch_installed):
        assert status_obj.loaded is False
        app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
            uid="setter-p4", email="setter@institution.edu", role=UserRole.QUESTION_SETTER
        )
        try:
            ml_resp = client.post(
                "/api/v1/papers/ml-stem",
                json={
                    "context": "Public key cryptography separates encryption and decryption keys.",
                    "difficulty": "medium",
                },
            )
            assert ml_resp.status_code == 503
        finally:
            app.dependency_overrides.clear()


def test_30000_question_bank_generation_and_leakage_benchmark() -> None:
    get_fingerprint_registry().reset_for_tests()
    get_paper_repository().reset_for_tests()
    get_security_audit_logger().reset_for_tests()

    bank_30k = _build_30k_question_bank()
    paper, keys = generate_constrained_paper(
        bank_30k,
        paper_id="PAPER-30K-001",
        exam_id="EXAM-30K-2026",
        subject_code="CS30K",
        seed=2026,
        created_by_uid="setter-30k",
    )
    assert len(paper.questions) == 90
    assert len(keys) == 90
    assert paper.validation.valid is True
    assert all(count == 9 for count in paper.topic_distribution.values())
    assert paper.difficulty_distribution == {"Easy": 30, "Medium": 30, "Hard": 30}
    assert all(count <= 6 for count in paper.setter_distribution.values())

    # Construct a 90-question test paper:
    # - 15 exact duplicates from bank_30k
    # - 15 near-duplicate rephrasings from bank_30k
    # - 60 fresh novel questions absent from bank_30k
    paper_inputs: list[BankReferenceQuestionInput] = []
    for idx, q in enumerate(paper.questions):
        if idx < 15:
            stem = q.question  # exact
        elif idx < 30:
            # Replace one minor phrase to create high phrase overlap (near-duplicate)
            stem = q.question.replace("Evaluate ", "Analyze ").replace("?", " in exam?")
        else:
            stem = f"Original capstone scenario question zeta_{idx} on quantum lattice invariants_{idx}?"
        paper_inputs.append(
            BankReferenceQuestionInput(
                question_id=q.question_id,
                set_id=paper.paper_id,
                topic=q.topic,
                question=stem,
            )
        )

    bank_inputs = [
        BankReferenceQuestionInput(
            question_id=b.question_id,
            set_id="BANK-30K",
            topic=b.topic,
            question=b.question,
        )
        for b in bank_30k
    ]

    t0 = time.perf_counter()
    analysis = analyze_paper_against_bank(
        PaperLeakageAnalyzeRequest(
            exam_id="EXAM-30K-2026",
            paper_id="PAPER-30K-001",
            paper_questions=paper_inputs,
            bank_questions=bank_inputs,
        ),
        actor_uid="inv-30k",
        actor_role=UserRole.INVESTIGATION_TEAM,
    )
    elapsed_sec = time.perf_counter() - t0

    assert analysis.total_paper_questions == 90
    assert analysis.total_bank_questions == 30000
    assert analysis.exact_match_count == 15
    assert analysis.near_duplicate_count >= 12
    assert analysis.overall_overlap_percentage == round(
        ((analysis.exact_match_count + analysis.near_duplicate_count) / 90) * 100.0, 2
    )
    assert elapsed_sec < 10.0  # fast inverted-index execution on 30,000-question bank

    markdown = format_paper_analysis_markdown(analysis.model_dump(mode="json"))
    assert markdown.startswith("# CIPHERVAULT — Question Paper Leakage Analysis")
    assert "correct_option" not in markdown


def test_labelled_leakage_benchmark_precision_recall_f1() -> None:
    """Evaluate detector precision/recall/F1 on an explicit ground-truth labelled set (no fake metrics)."""
    get_fingerprint_registry().reset_for_tests()
    get_paper_repository().reset_for_tests()
    get_security_audit_logger().reset_for_tests()

    bank = [
        BankReferenceQuestionInput(
            question_id="B1",
            set_id="Bank",
            topic="Algorithms",
            question="What is the worst case time complexity of binary search on a sorted array?",
        ),
        BankReferenceQuestionInput(
            question_id="B2",
            set_id="Bank",
            topic="OS",
            question="Which four Coffman conditions are necessary for process deadlock in operating systems?",
        ),
        BankReferenceQuestionInput(
            question_id="B3",
            set_id="Bank",
            topic="Networks",
            question="How does TCP congestion avoidance adjust the window size using AIMD after threshold?",
        ),
        BankReferenceQuestionInput(
            question_id="B4",
            set_id="Bank",
            topic="Crypto",
            question="Why must AES-GCM never reuse a 96-bit nonce with the same encryption key?",
        ),
        BankReferenceQuestionInput(
            question_id="B5",
            set_id="Bank",
            topic="DBMS",
            question="Explain why Boyce-Codd Normal Form eliminates dependency anomalies on candidate keys.",
        ),
        BankReferenceQuestionInput(
            question_id="B6",
            set_id="Bank",
            topic="Compilers",
            question="Distinguish between LL(1) top-down predictive parsing and LR(1) bottom-up shift-reduce parsing.",
        ),
    ]

    # (stem, ground_truth_is_textual_leak)
    labelled_cases = [
        # Positives: exact or near-duplicate leaked items
        ("What is the worst case time complexity of binary search on a sorted array?", True),
        ("Which four Coffman conditions are necessary for process deadlock in operating systems", True),
        ("How does TCP congestion avoidance adjust window size using AIMD after threshold?", True),
        ("Why must AES-GCM never reuse a 96-bit nonce with the exact same encryption key?", True),
        ("Explain why Boyce-Codd Normal Form eliminates dependency anomalies on super keys.", True),
        # Negatives: novel or distinct questions that share domain at most superficially
        ("Calculate the eigenvalues of a symmetric 3x3 Hermitian matrix over real scalars.", False),
        ("Describe how red-black trees rebalance nodes using color flips and rotations.", False),
        ("Compare MapReduce shuffle latency against Apache Spark resilient distributed datasets.", False),
        ("What is the maximum throughput of an optical fiber transceiver using NRZ modulation?", False),
        ("Prove that every planar bipartite graph has a vertex chromatic number at most two.", False),
    ]

    paper_inputs = [
        BankReferenceQuestionInput(
            question_id=f"EV-{idx}",
            set_id="EvalPaper",
            topic="Eval",
            question=stem,
        )
        for idx, (stem, _) in enumerate(labelled_cases, start=1)
    ]

    res = analyze_paper_against_bank(
        PaperLeakageAnalyzeRequest(
            exam_id="EXAM-EVAL",
            paper_id="PAPER-EVAL",
            paper_questions=paper_inputs,
            bank_questions=bank,
        ),
        actor_uid="inv-eval",
        actor_role=UserRole.INVESTIGATION_TEAM,
    )

    tp = fp = fn = tn = 0
    for ev, (_, truth) in zip(res.question_evidence, labelled_cases, strict=True):
        predicted_leak = ev.match_category in ("exact_match", "near_duplicate")
        if predicted_leak and truth:
            tp += 1
        elif predicted_leak and not truth:
            fp += 1
        elif not predicted_leak and truth:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0
    assert tp == 5
    assert fp == 0
    assert fn == 0
    assert tn == 5
    assert precision == 1.0
    assert recall == 1.0
    assert f1 == 1.0


def test_sqlite_wal_backup_and_restart_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "ciphervault_primary.db"
    backup_path = tmp_path / "ciphervault_backup.db"

    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("PERSISTENCE_BACKEND", "sqlite")
    monkeypatch.setenv("MASTER_KEK_SECRET", "ciphervault-backup-test-master-kek")
    monkeypatch.setenv("SESSION_SECRET", "ciphervault-backup-test-session-secret")
    get_settings.cache_clear()
    settings = get_settings()
    reload_all_persistent_stores(settings)

    store = get_auth_store()
    reg = store.submit_pending_registration(
        full_name="Dr. Backup Verify",
        email="backup.verify@institution.edu",
        password="StrongPassword123!",
        requested_role=UserRole.TRUSTEE,
        organization="Exam Board",
        supporting_info="EMP-BKP-1",
    )

    # Online SQLite WAL backup API -> restore into a separate DB -> reload stores
    src_conn = sqlite3.connect(db_path)
    dst_conn = sqlite3.connect(backup_path)
    try:
        src_conn.backup(dst_conn)
        integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert integrity == "ok"
    finally:
        dst_conn.close()
        src_conn.close()

    monkeypatch.setenv("DATABASE_PATH", str(backup_path))
    get_settings.cache_clear()
    backup_settings = get_settings()
    reload_all_persistent_stores(backup_settings)

    restored_list = get_auth_store().list_registrations()
    assert any(r.request_id == reg.request_id and r.email == "backup.verify@institution.edu" for r in restored_list)
