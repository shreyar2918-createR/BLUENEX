import { useEffect, useMemo, useState, type FormEvent } from "react";
import { CheckCircle2, Cpu, Eye, FileText, KeyRound, Layers, PlusCircle, ShieldCheck } from "lucide-react";
import { AppShell } from "../components/AppShell";
import { DashboardCard, DistributionChart } from "../components/DashboardCard";
import { DataTable, type DataColumn } from "../components/DataTable";
import { SearchFilterBar } from "../components/SearchFilterBar";
import { NotificationBanner, type NotificationItem } from "../components/StateNotice";
import { VaultTelemetryRing } from "../components/SecurityVisualizations";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { formatApiError } from "../services/apiClient";
import { paperEngineApi } from "../services/paperEngineApi";
import {
  DEFAULT_EXAM_TOPICS,
  ECOSYSTEM_CONSTRAINTS,
  type ArchiveSetMetadata,
  type ConfidentialAnswerKeyResponse,
  type DifficultyLevel,
  type PaperDraftResponse,
  type PaperQuestionRecord,
  type PaperValidationReport,
  type QuestionBankEntry,
  type QuestionItem,
  type SealPaperResponse,
  type T5ModelStatus,
  type T5StemGenerateResponse,
} from "../types/api";

interface StagedQuestion extends QuestionItem {
  submissionStatus: "draft_local";
  validationStatus: "pending_backend";
}

export function QuestionSetterPage() {
  const { user, getIdToken } = useAuth();
  const [notice, setNotice] = useState<NotificationItem | null>(null);

  // Question bank authoring state (session-staged UI only; full bank persistence uses question_pool)
  const [prompt, setPrompt] = useState("");
  const [topic, setTopic] = useState<string>(DEFAULT_EXAM_TOPICS[0]);
  const [difficulty, setDifficulty] = useState<DifficultyLevel>("medium");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [stagedQuestions, setStagedQuestions] = useState<StagedQuestion[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [topicFilter, setTopicFilter] = useState("all");

  // Archive sets, validation, preview & confidential key retrieval state
  const [archiveSets, setArchiveSets] = useState<ArchiveSetMetadata[]>([]);
  const [originalSetId, setOriginalSetId] = useState<string>("Set_23");
  const [loadingSets, setLoadingSets] = useState(false);
  const [setsError, setSetsError] = useState<string | null>(null);
  const [selectedSetId, setSelectedSetId] = useState<string>("Set_23");
  const [validatingPaper, setValidatingPaper] = useState(false);
  const [validationReport, setValidationReport] = useState<PaperValidationReport | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [previewPaperId, setPreviewPaperId] = useState<string | null>(null);
  const [previewQuestions, setPreviewQuestions] = useState<PaperQuestionRecord[]>([]);
  const [previewTotalCount, setPreviewTotalCount] = useState<number>(0);
  const [loadingAnswerKey, setLoadingAnswerKey] = useState(false);
  const [answerKeyData, setAnswerKeyData] = useState<ConfidentialAnswerKeyResponse | null>(null);

  // ML T5 Stem Generator state
  const [modelStatus, setModelStatus] = useState<T5ModelStatus | null>(null);
  const [mlContext, setMlContext] = useState("");
  const [mlAnswer, setMlAnswer] = useState("");
  const [mlDifficulty, setMlDifficulty] = useState<DifficultyLevel>("medium");
  const [generatingStem, setGeneratingStem] = useState(false);
  const [stemResult, setStemResult] = useState<T5StemGenerateResponse | null>(null);

  // Paper generation & watermarking request state
  const [examId, setExamId] = useState("EXAM-2026-CS101");
  const [subjectCode, setSubjectCode] = useState("CS101");
  const [setterIdsText, setSetterIdsText] = useState(
    Array.from({ length: 15 }, (_, idx) => `setter_${String(idx + 1).padStart(2, "0")}`).join(", ")
  );
  const [easyCount, setEasyCount] = useState(30);
  const [mediumCount, setMediumCount] = useState(30);
  const [hardCount, setHardCount] = useState(30);
  const [questionPoolJson, setQuestionPoolJson] = useState("");
  const [generating, setGenerating] = useState(false);
  const [paperResult, setPaperResult] = useState<PaperDraftResponse | null>(null);

  const [watermarkPaperId, setWatermarkPaperId] = useState("");
  const [watermarkCentresText, setWatermarkCentresText] = useState("CENTRE-001, CENTRE-002");
  const [watermarking, setWatermarking] = useState(false);
  const [watermarkResult, setWatermarkResult] = useState<SealPaperResponse | null>(null);

  useEffect(() => {
    let active = true;
    async function loadInitialEngineState() {
      setLoadingSets(true);
      setSetsError(null);
      try {
        const [setsRes, statusRes] = await Promise.all([
          paperEngineApi.listArchiveSets(getIdToken),
          paperEngineApi.getModelStatus(getIdToken),
        ]);
        if (!active) return;
        setArchiveSets(setsRes.sets);
        setOriginalSetId(setsRes.original_set_id);
        if (setsRes.sets.length > 0 && !setsRes.sets.some((s) => s.set_id === selectedSetId)) {
          setSelectedSetId(setsRes.original_set_id || setsRes.sets[0].set_id);
        }
        setModelStatus(statusRes);
      } catch (err) {
        if (!active) return;
        const formatted = formatApiError(err);
        setSetsError(formatted.message);
      } finally {
        if (active) setLoadingSets(false);
      }
    }
    void loadInitialEngineState();
    return () => {
      active = false;
    };
  }, [getIdToken]);

  function handleSaveQuestion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!prompt.trim()) return;

    if (editingId) {
      setStagedQuestions((prev) =>
        prev.map((q) => (q.question_id === editingId ? { ...q, prompt: prompt.trim(), topic, difficulty } : q))
      );
      setEditingId(null);
      setNotice({
        id: `q-edit-${Date.now()}`,
        tone: "info",
        title: "Staged Question Updated",
        message: "Updated in local authoring workspace.",
      });
    } else {
      const nextQuestion: StagedQuestion = {
        question_id: `Q-${String(stagedQuestions.length + 1).padStart(4, "0")}`,
        prompt: prompt.trim(),
        marks: ECOSYSTEM_CONSTRAINTS.MARKS_PER_QUESTION,
        topic,
        setter_id: user?.uid ?? "current-setter",
        difficulty,
        submissionStatus: "draft_local",
        validationStatus: "pending_backend",
      };
      setStagedQuestions((prev) => [nextQuestion, ...prev]);
      setNotice({
        id: `q-add-${Date.now()}`,
        tone: "info",
        title: "Question Staged",
        message: `Added ${nextQuestion.question_id} (${nextQuestion.marks} mark) in session.`,
      });
    }
    setPrompt("");
  }

  async function handleValidateSet(targetId: string, source: "archive" | "generated") {
    setNotice(null);
    setValidatingPaper(true);
    try {
      const report = await paperEngineApi.validatePaper(
        source === "archive"
          ? { set_id: targetId, require_difficulty_and_setter: false }
          : { paper_id: targetId, require_difficulty_and_setter: true },
        getIdToken
      );
      setValidationReport(report);
      setNotice({
        id: `val-${Date.now()}`,
        tone: report.valid ? "success" : "warning",
        title: report.valid ? "Paper Structure Validated" : "Validation Checks Reported Gaps",
        message: `${report.source_id}: ${report.total_questions} questions checked (${report.duplicate_question_texts} duplicate texts).`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `val-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setValidatingPaper(false);
    }
  }

  async function handlePreviewOrRetrieve(targetId: string, fullPaper: boolean) {
    setNotice(null);
    setLoadingPreview(true);
    setAnswerKeyData(null);
    try {
      if (fullPaper) {
        const paper = await paperEngineApi.retrieveStudentPaper(targetId, getIdToken);
        setPreviewPaperId(paper.paper_id);
        setPreviewQuestions(paper.questions);
        setPreviewTotalCount(paper.question_count);
        setValidationReport(paper.validation);
      } else {
        const preview = await paperEngineApi.previewPaper(targetId, 10, getIdToken);
        setPreviewPaperId(preview.paper_id);
        setPreviewQuestions(preview.questions);
        setPreviewTotalCount(preview.question_count);
        setValidationReport(preview.validation);
      }
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `prev-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingPreview(false);
    }
  }

  async function handleFetchConfidentialAnswerKey(targetId: string) {
    setNotice(null);
    setLoadingAnswerKey(true);
    try {
      const res = await paperEngineApi.getAnswerKey(targetId, getIdToken);
      setAnswerKeyData(res);
      setNotice({
        id: `ak-ok-${Date.now()}`,
        tone: "info",
        title: "Confidential Answer Key Loaded",
        message: `Loaded ${res.answer_key_count} keys for ${res.paper_id} (restricted to setters/admin).`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `ak-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingAnswerKey(false);
    }
  }

  async function handleGenerateMlStem(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    setGeneratingStem(true);
    setStemResult(null);
    try {
      const res = await paperEngineApi.generateMlStem(
        {
          context: mlContext.trim(),
          difficulty: mlDifficulty,
          answer: mlAnswer.trim(),
        },
        getIdToken
      );
      setStemResult(res);
      setPrompt(res.generated_question);
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `ml-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setGeneratingStem(false);
    }
  }

  async function handleGeneratePaperRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    const setterIds = setterIdsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const topicDistribution: Record<string, number> = {};
    for (const t of DEFAULT_EXAM_TOPICS) {
      topicDistribution[t] = ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_TOPIC;
    }

    if (easyCount + mediumCount + hardCount !== ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER) {
      setNotice({
        id: `diff-err-${Date.now()}`,
        tone: "error",
        title: "Invalid Difficulty Distribution",
        message: `Easy + Medium + Hard must total ${ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER} questions.`,
      });
      return;
    }

    let parsedPool: QuestionBankEntry[] | undefined;
    if (questionPoolJson.trim()) {
      try {
        const raw = JSON.parse(questionPoolJson);
        if (!Array.isArray(raw)) {
          throw new Error("Question pool JSON must be an array.");
        }
        parsedPool = raw as QuestionBankEntry[];
      } catch (parseErr) {
        setNotice({
          id: `pool-err-${Date.now()}`,
          tone: "error",
          title: "Invalid Question Pool JSON",
          message: parseErr instanceof Error ? parseErr.message : "Could not parse question pool JSON.",
        });
        return;
      }
    }

    setGenerating(true);
    try {
      const res = await paperEngineApi.generatePaper(
        {
          exam_id: examId.trim(),
          subject_code: subjectCode.trim(),
          topic_distribution: topicDistribution,
          setter_ids: setterIds,
          total_questions: ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER,
          questions_per_topic: ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_TOPIC,
          max_questions_per_setter: ECOSYSTEM_CONSTRAINTS.MAX_QUESTIONS_PER_SETTER_IN_PAPER,
          difficulty_distribution: {
            easy: easyCount,
            medium: mediumCount,
            hard: hardCount,
          },
          total_marks: ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER * ECOSYSTEM_CONSTRAINTS.MARKS_PER_QUESTION,
          question_pool: parsedPool,
        },
        getIdToken
      );
      setPaperResult(res);
      setWatermarkPaperId(res.paper_id);
      if (res.validation) setValidationReport(res.validation);
      setNotice({
        id: `gen-ok-${Date.now()}`,
        tone: "success",
        title: "Constrained Paper Generated",
        message: `Paper ${res.paper_id} (${res.validation_status}, ${res.total_questions} Qs) created and stored without answer-key exposure.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `gen-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setGenerating(false);
    }
  }

  async function handleWatermarkRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    const centreIds = watermarkCentresText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    setWatermarking(true);
    try {
      const res = await paperEngineApi.embedWatermarks(
        { paper_id: watermarkPaperId.trim(), centre_ids: centreIds },
        getIdToken
      );
      setWatermarkResult(res);
      setNotice({
        id: `wm-ok-${Date.now()}`,
        tone: "success",
        title: "Watermarking Completed",
        message: `Sealed SHA-256: ${res.sealed_sha256}`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `wm-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setWatermarking(false);
    }
  }

  const filteredQuestions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return stagedQuestions.filter((item) => {
      const matchesText =
        !q ||
        item.question_id.toLowerCase().includes(q) ||
        item.prompt.toLowerCase().includes(q);
      const matchesTopic = topicFilter === "all" || item.topic === topicFilter;
      return matchesText && matchesTopic;
    });
  }, [stagedQuestions, searchQuery, topicFilter]);

  const topicChartItems = Object.entries(
    paperResult?.topic_distribution ?? validationReport?.topic_counts ?? {}
  ).map(([t, count]) => ({
    label: t,
    value: count,
    max: ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_TOPIC,
  }));

  const setterChartItems = Object.entries(paperResult?.setter_distribution ?? {}).map(
    ([setterId, count]) => ({
      label: setterId,
      value: count,
      max: ECOSYSTEM_CONSTRAINTS.MAX_QUESTIONS_PER_SETTER_IN_PAPER,
    })
  );

  const questionColumns: DataColumn<StagedQuestion>[] = [
    { key: "id", header: "ID", className: "font-mono", render: (q) => q.question_id },
    { key: "topic", header: "Topic", render: (q) => q.topic },
    {
      key: "difficulty",
      header: "Difficulty",
      render: (q) => (
        <StatusBadge
          label={q.difficulty}
          tone={q.difficulty === "hard" ? "danger" : q.difficulty === "medium" ? "warning" : "success"}
        />
      ),
    },
    { key: "marks", header: "Marks", render: (q) => q.marks },
    {
      key: "prompt",
      header: "Question",
      render: (q) => <span className="line-clamp-2 max-w-xs">{q.prompt}</span>,
    },
    {
      key: "status",
      header: "Validation",
      render: (q) => <StatusBadge label={q.validationStatus} tone="neutral" />,
    },
    {
      key: "actions",
      header: "Action",
      render: (q) => (
        <button
          type="button"
          onClick={() => {
            setEditingId(q.question_id);
            setPrompt(q.prompt);
            setTopic(q.topic);
            setDifficulty(q.difficulty);
          }}
          className="text-xs font-medium text-vault-neon hover:text-emerald-300"
        >
          Edit
        </button>
      ),
    },
  ];

  const activeTargetId = paperResult?.paper_id ?? selectedSetId;
  const activeSource: "archive" | "generated" = paperResult ? "generated" : "archive";

  return (
    <AppShell title="Question Setter & Paper Generation Workspace">
      <div className="space-y-6">
        {notice && <NotificationBanner item={notice} onDismiss={() => setNotice(null)} />}

        <div className="grid gap-4 lg:grid-cols-4">
          <div className="cv-card p-5 lg:col-span-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-vault-neon">
                Question Setter Console · Constrained Assembly
              </span>
              <StatusBadge
                label={modelStatus?.loaded ? "T5 ML Model Loaded" : "ML Standby"}
                tone={modelStatus?.loaded ? "success" : "neutral"}
              />
            </div>
            <p className="mt-2 text-xs text-vault-muted">
              Manage 33 archive sets, stage candidate prompts, run 90-question constrained paper generation (10 topics × 9 Qs, max 6 per setter), and embed centre watermarks inside encrypted CIPHERVAULT storage.
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <DashboardCard
                title="Archive Paper Sets"
                value={`${archiveSets.length || 0} / 33 Sets`}
                subtitle={`Original set marker: ${originalSetId}`}
                badge={{
                  label: loadingSets ? "Loading" : setsError ? "Offline" : "Loaded",
                  tone: loadingSets ? "info" : setsError ? "warning" : "success",
                }}
                icon={<Layers className="h-4 w-4" />}
              />
              <DashboardCard
                title="Paper Structure"
                value={`${ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER} Questions`}
                subtitle={`Exactly ${ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_TOPIC} per topic across ${ECOSYSTEM_CONSTRAINTS.TOPICS_COUNT} topics`}
                badge={{ label: `Max ${ECOSYSTEM_CONSTRAINTS.MAX_QUESTIONS_PER_SETTER_IN_PAPER}/Setter`, tone: "neutral" }}
                icon={<PlusCircle className="h-4 w-4" />}
              />
              <DashboardCard
                title="Validation Status"
                value={
                  validationReport
                    ? validationReport.valid
                      ? "VALID"
                      : "GAPS FOUND"
                    : paperResult
                    ? paperResult.validation_status.toUpperCase()
                    : "NOT RUN"
                }
                subtitle="Structural & constraint validation"
                badge={{
                  label: validationReport?.valid ? "All Checks Passed" : "Review Checks",
                  tone: validationReport?.valid ? "success" : "warning",
                }}
                icon={<CheckCircle2 className="h-4 w-4" />}
              />
              <DashboardCard
                title="T5 ML Question Engine"
                value={modelStatus?.loaded ? "READY" : "STANDBY"}
                subtitle={modelStatus?.model_name ?? "Avinash250325/T5BaseQuestionGeneration"}
                badge={{
                  label: watermarkResult ? watermarkResult.status : modelStatus?.download_enabled ? "Download On" : "Weights Disabled",
                  tone: modelStatus?.loaded ? "success" : "neutral",
                }}
                icon={<Cpu className="h-4 w-4" />}
              />
            </div>
          </div>

          <VaultTelemetryRing
            label="Constraint Readiness"
            valueText={
              validationReport
                ? `${validationReport.checks.filter((c) => c.passed).length}/${validationReport.checks.length}`
                : `${easyCount + mediumCount + hardCount}/${ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER}`
            }
            subtitle={
              validationReport
                ? validationReport.valid
                  ? "All backend paper checks passing"
                  : "Validation gaps detected"
                : "Difficulty target allocation (E/M/H)"
            }
            percentage={
              validationReport && validationReport.checks.length > 0
                ? (validationReport.checks.filter((c) => c.passed).length / validationReport.checks.length) * 100
                : Math.min(100, ((easyCount + mediumCount + hardCount) / ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER) * 100)
            }
            tone={
              validationReport
                ? validationReport.valid
                  ? "neon"
                  : "warning"
                : easyCount + mediumCount + hardCount === ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER
                ? "neon"
                : "danger"
            }
          />
        </div>

        {/* 33 Archive Sets & Validation / Preview Console */}
        <section className="cv-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-white">
                33 Archive Paper Sets &amp; Secure Paper Inspector
              </h2>
              <p className="mt-1 text-xs text-vault-muted">
                Inspect validated archive sets from <code className="font-mono text-vault-neon">GHOST_PAPER_All_33_Sets.zip</code> or newly generated papers. Student endpoints never expose answer keys.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="archive-set-select" className="sr-only">
                Select Archive Set
              </label>
              <select
                id="archive-set-select"
                value={selectedSetId}
                onChange={(e) => setSelectedSetId(e.target.value)}
                disabled={archiveSets.length === 0}
                className="rounded-lg border border-vault-border bg-vault-bg px-3 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
              >
                {archiveSets.length === 0 ? (
                  <option value={selectedSetId}>{selectedSetId} (awaiting backend)</option>
                ) : (
                  archiveSets.map((s) => (
                    <option key={s.set_id} value={s.set_id}>
                      {s.set_id}
                      {s.is_original_set ? " (Original)" : ""} · {s.question_count} Qs ·{" "}
                      {s.duplicate_question_texts} dup texts
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                disabled={validatingPaper}
                onClick={() => void handleValidateSet(selectedSetId, "archive")}
                className="cv-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {validatingPaper ? "Validating..." : "Validate Set"}
              </button>
              <button
                type="button"
                disabled={loadingPreview}
                onClick={() => void handlePreviewOrRetrieve(selectedSetId, false)}
                className="cv-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <Eye className="h-3.5 w-3.5" />
                {loadingPreview ? "Loading..." : "Preview (10 Qs)"}
              </button>
              <button
                type="button"
                disabled={loadingPreview}
                onClick={() => void handlePreviewOrRetrieve(selectedSetId, true)}
                className="cv-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <FileText className="h-3.5 w-3.5" />
                Retrieve Full Paper
              </button>
              <button
                type="button"
                disabled={loadingAnswerKey}
                onClick={() => void handleFetchConfidentialAnswerKey(activeTargetId)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-950/30 px-3 py-1.5 text-xs font-medium text-amber-300 transition hover:bg-amber-950/50 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {loadingAnswerKey
                  ? "Unlocking..."
                  : `View Answer Key (${activeSource === "generated" ? paperResult?.paper_id : selectedSetId})`}
              </button>
            </div>
          </div>

          {setsError && (
            <p className="mt-3 text-xs text-amber-300">
              Archive metadata unavailable: {setsError}
            </p>
          )}

          {validationReport && (
            <div className="mt-4 rounded-lg border border-vault-border bg-vault-bg/80 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-semibold text-white">
                  Validation Report — {validationReport.source_id}
                </p>
                <StatusBadge
                  label={validationReport.valid ? "STRICTLY VALID" : "VALIDATION FAILED"}
                  tone={validationReport.valid ? "success" : "warning"}
                />
              </div>
              <p className="mt-1 text-xs text-vault-muted">{validationReport.disclaimer}</p>
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                {validationReport.checks.map((chk) => (
                  <div
                    key={chk.name}
                    className="flex items-start justify-between gap-2 rounded border border-vault-border bg-vault-surface/70 px-3 py-2 text-xs"
                  >
                    <div>
                      <p className="font-medium text-white">{chk.name}</p>
                      <p className="text-vault-muted">{chk.detail}</p>
                    </div>
                    <StatusBadge label={chk.passed ? "PASS" : "FAIL"} tone={chk.passed ? "success" : "danger"} />
                  </div>
                ))}
              </div>
            </div>
          )}

          {previewQuestions.length > 0 && (
            <div className="mt-4 space-y-2">
              <div className="flex items-center justify-between text-xs text-vault-muted">
                <span>
                  Student-Safe Preview for <strong className="text-white">{previewPaperId}</strong> ({previewQuestions.length} of{" "}
                  {previewTotalCount} questions shown · answer keys excluded)
                </span>
                {paperResult && (
                  <button
                    type="button"
                    onClick={() => void handlePreviewOrRetrieve(paperResult.paper_id, false)}
                    className="text-vault-neon hover:underline"
                  >
                    Preview Latest Generated ({paperResult.paper_id})
                  </button>
                )}
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                {previewQuestions.map((q) => (
                  <div key={q.question_id} className="rounded-lg border border-vault-border bg-vault-bg/75 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2 text-vault-muted">
                      <span className="font-mono text-vault-neon">
                        #{q.question_number} · {q.question_id}
                      </span>
                      <span>{q.topic}</span>
                    </div>
                    <p className="mt-1.5 font-medium text-white">{q.question}</p>
                    <ul className="mt-2 grid grid-cols-2 gap-1 text-slate-300">
                      <li>A) {q.option_A}</li>
                      <li>B) {q.option_B}</li>
                      <li>C) {q.option_C}</li>
                      <li>D) {q.option_D}</li>
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          )}

          {answerKeyData && (
            <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-950/20 p-4">
              <p className="text-xs font-semibold text-amber-200">
                Confidential Answer Key — {answerKeyData.paper_id} ({answerKeyData.answer_key_count} entries)
              </p>
              <div className="mt-2 grid max-h-48 gap-1.5 overflow-y-auto sm:grid-cols-3">
                {answerKeyData.answer_keys.slice(0, 15).map((k) => (
                  <div
                    key={k.question_id}
                    className="rounded border border-amber-500/20 bg-vault-bg/80 px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <span className="font-mono text-amber-300">{k.question_id}</span> →{" "}
                    <strong>Option {k.correct_option}</strong>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-6">
            <section className="cv-card p-5">
              <h2 className="text-sm font-semibold text-white">
                {editingId ? `Edit Question (${editingId})` : "Add Question to Bank"}
              </h2>
              <p className="mt-1 text-xs text-vault-muted">
                Each question carries {ECOSYSTEM_CONSTRAINTS.MARKS_PER_QUESTION} mark across{" "}
                {ECOSYSTEM_CONSTRAINTS.TOPICS_COUNT} syllabus topics.
              </p>
              <form onSubmit={handleSaveQuestion} className="mt-4 space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="q-topic" className="block text-xs font-medium text-slate-300">
                      Topic
                    </label>
                    <select
                      id="q-topic"
                      value={topic}
                      onChange={(e) => setTopic(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                    >
                      {DEFAULT_EXAM_TOPICS.map((t) => (
                        <option key={t} value={t}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="q-diff" className="block text-xs font-medium text-slate-300">
                      Difficulty
                    </label>
                    <select
                      id="q-diff"
                      value={difficulty}
                      onChange={(e) => setDifficulty(e.target.value as DifficultyLevel)}
                      className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                    >
                      <option value="easy">Easy</option>
                      <option value="medium">Medium</option>
                      <option value="hard">Hard</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label htmlFor="q-prompt" className="block text-xs font-medium text-slate-300">
                    Question Prompt (1 Mark)
                  </label>
                  <textarea
                    id="q-prompt"
                    rows={3}
                    required
                    value={prompt}
                    onChange={(e) => setPrompt(e.target.value)}
                    placeholder="Enter unambiguous examination question text..."
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="cv-btn-primary px-4 py-2 text-xs"
                  >
                    {editingId ? "Update Question" : "Stage Question"}
                  </button>
                  {editingId && (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(null);
                        setPrompt("");
                      }}
                      className="cv-btn-secondary px-3 py-2 text-xs"
                    >
                      Cancel Edit
                    </button>
                  )}
                </div>
              </form>
            </section>

            <section className="cv-card p-5">
              <h2 className="text-sm font-semibold text-white">
                ML Question Stem Assistant (<code className="font-mono text-vault-neon">T5BaseQuestionGeneration</code>)
              </h2>
              <p className="mt-1 text-xs text-vault-muted">
                {modelStatus?.fallback_reason ??
                  "Generates a candidate question stem using Avinash250325/T5BaseQuestionGeneration (human review required)."}
              </p>
              <form onSubmit={(e) => void handleGenerateMlStem(e)} className="mt-3 space-y-2.5">
                <textarea
                  rows={2}
                  required
                  value={mlContext}
                  onChange={(e) => setMlContext(e.target.value)}
                  placeholder="Paste textbook context paragraph (min 10 chars)..."
                  className="w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                />
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    type="text"
                    value={mlAnswer}
                    onChange={(e) => setMlAnswer(e.target.value)}
                    placeholder="Target answer cue (optional)"
                    className="rounded-lg border border-vault-border bg-vault-bg px-3 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                  <select
                    value={mlDifficulty}
                    onChange={(e) => setMlDifficulty(e.target.value as DifficultyLevel)}
                    className="rounded-lg border border-vault-border bg-vault-bg px-3 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                  >
                    <option value="easy">Easy</option>
                    <option value="medium">Medium</option>
                    <option value="hard">Hard</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={generatingStem}
                  className="cv-btn-secondary px-3.5 py-1.5 text-xs disabled:opacity-50"
                >
                  {generatingStem ? "Generating Stem..." : "Generate Candidate Stem"}
                </button>
                {stemResult && (
                  <p className="rounded border border-vault-neon/30 bg-vault-bg p-2.5 text-xs text-vault-neon">
                    {stemResult.generated_question}
                  </p>
                )}
              </form>
            </section>
          </div>

          <section className="cv-card p-5">
            <h2 className="text-sm font-semibold text-white">
              Paper Generation &amp; Watermark Request
            </h2>
            <p className="mt-1 text-xs text-vault-muted">
              Dispatches strict 90-question generation to <code className="font-mono text-vault-neon">POST /api/v1/papers/generate</code>.
            </p>
            <form onSubmit={(e) => void handleGeneratePaperRequest(e)} className="mt-4 space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="pg-exam" className="block text-xs font-medium text-slate-300">
                    Exam ID
                  </label>
                  <input
                    id="pg-exam"
                    type="text"
                    required
                    value={examId}
                    onChange={(e) => setExamId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="pg-sub" className="block text-xs font-medium text-slate-300">
                    Subject Code
                  </label>
                  <input
                    id="pg-sub"
                    type="text"
                    required
                    value={subjectCode}
                    onChange={(e) => setSubjectCode(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="pg-setters" className="block text-xs font-medium text-slate-300">
                  Eligible Setter IDs (min 15 for 90 Qs at max 6/setter)
                </label>
                <input
                  id="pg-setters"
                  type="text"
                  required
                  value={setterIdsText}
                  onChange={(e) => setSetterIdsText(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label htmlFor="pg-easy" className="block text-xs text-vault-muted">
                    Easy
                  </label>
                  <input
                    id="pg-easy"
                    type="number"
                    min={0}
                    max={90}
                    value={easyCount}
                    onChange={(e) => setEasyCount(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-2.5 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="pg-med" className="block text-xs text-vault-muted">
                    Medium
                  </label>
                  <input
                    id="pg-med"
                    type="number"
                    min={0}
                    max={90}
                    value={mediumCount}
                    onChange={(e) => setMediumCount(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-2.5 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="pg-hard" className="block text-xs text-vault-muted">
                    Hard
                  </label>
                  <input
                    id="pg-hard"
                    type="number"
                    min={0}
                    max={90}
                    value={hardCount}
                    onChange={(e) => setHardCount(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-2.5 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="pg-pool" className="block text-xs font-medium text-slate-300">
                  Enriched Question Pool JSON (optional; requires topic, difficulty, setter_id, options, correct_option)
                </label>
                <textarea
                  id="pg-pool"
                  rows={3}
                  value={questionPoolJson}
                  onChange={(e) => setQuestionPoolJson(e.target.value)}
                  placeholder='[{"question_id":"Q1","subject":"Science","topic":"...","question":"...","option_A":"...","option_B":"...","option_C":"...","option_D":"...","correct_option":"A","difficulty":"Easy","setter_id":"setter_01"}]'
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 font-mono text-[11px] text-white focus:border-vault-neon focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={generating}
                className="cv-btn-primary px-4 py-2 text-xs disabled:opacity-50"
              >
                {generating ? "Generating..." : "Request 90-Question Paper"}
              </button>
            </form>

            <form
              onSubmit={(e) => void handleWatermarkRequest(e)}
              className="mt-5 space-y-2 border-t border-vault-border pt-4"
            >
              <p className="text-xs font-medium text-slate-300">
                Centre Watermarking (<code className="font-mono text-vault-neon">POST /api/v1/papers/watermark</code>)
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                <input
                  type="text"
                  required
                  value={watermarkPaperId}
                  onChange={(e) => setWatermarkPaperId(e.target.value)}
                  placeholder="Paper ID"
                  className="rounded-lg border border-vault-border bg-vault-bg px-3 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                />
                <input
                  type="text"
                  required
                  value={watermarkCentresText}
                  onChange={(e) => setWatermarkCentresText(e.target.value)}
                  placeholder="CENTRE-001, CENTRE-002"
                  className="rounded-lg border border-vault-border bg-vault-bg px-3 py-1.5 text-xs text-white focus:border-vault-neon focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={watermarking}
                className="cv-btn-secondary px-3.5 py-1.5 text-xs disabled:opacity-50"
              >
                {watermarking ? "Embedding..." : "Embed Centre Watermarks"}
              </button>
            </form>
          </section>
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <DashboardCard
            title="Topic Distribution (Target: 9 per Topic)"
            subtitle="Populated from backend PaperDraftResponse or ValidationReport"
          >
            <DistributionChart items={topicChartItems} />
          </DashboardCard>
          <DashboardCard
            title="Setter Distribution (Max 6 per Setter)"
            subtitle="Populated from backend PaperDraftResponse"
          >
            <DistributionChart items={setterChartItems} />
          </DashboardCard>
        </div>

        <section className="space-y-3">
          <SearchFilterBar
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            searchPlaceholder="Search staged questions..."
            filterLabel="Topic"
            filterValue={topicFilter}
            onFilterChange={setTopicFilter}
            filterOptions={[
              { label: "All Topics", value: "all" },
              ...DEFAULT_EXAM_TOPICS.map((t) => ({ label: t, value: t })),
            ]}
          />
          <DataTable
            columns={questionColumns}
            rows={filteredQuestions}
            rowKey={(q) => q.question_id}
            emptyTitle="No questions staged in this session"
            emptyDescription="Use 'Add Question to Bank' above to stage questions for validation."
          />
        </section>
      </div>
    </AppShell>
  );
}