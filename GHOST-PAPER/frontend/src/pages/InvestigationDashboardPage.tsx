import { useCallback, useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from "react";
import { AlertTriangle, FileSearch, FileText, ScanLine, ShieldAlert } from "lucide-react";
import { AppShell } from "../components/AppShell";
import { DashboardCard } from "../components/DashboardCard";
import { DataTable, type DataColumn } from "../components/DataTable";
import { SearchFilterBar } from "../components/SearchFilterBar";
import { NotificationBanner, type NotificationItem } from "../components/StateNotice";
import { VaultTelemetryRing } from "../components/SecurityVisualizations";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { aiLeakApi } from "../services/aiLeakApi";
import { formatApiError } from "../services/apiClient";
import type {
  LeakDocumentMimeType,
  LeakMatchItem,
  LeakTraceReportResponse,
  PaperLeakageAnalysisResponse,
} from "../types/api";

type HumanReviewStatus =
  | "pending_review"
  | "under_investigation"
  | "corroborated"
  | "inconclusive_dismissed";

interface InvestigationCase extends LeakTraceReportResponse {
  humanReview: HumanReviewStatus;
}

async function computeSha256Hex(buffer: ArrayBuffer): Promise<string | null> {
  if (!globalThis.crypto?.subtle) {
    return null;
  }
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function InvestigationDashboardPage() {
  const { getIdToken } = useAuth();
  const [examId, setExamId] = useState("EXAM-2026-CS101");
  const [documentName, setDocumentName] = useState("suspected-leak.txt");
  const [mimeType, setMimeType] = useState<LeakDocumentMimeType>("text/plain");
  const [suspectedText, setSuspectedText] = useState("");
  const [documentSha256, setDocumentSha256] = useState("");
  const [sourceLabel, setSourceLabel] = useState("");
  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [caseSearch, setCaseSearch] = useState("");
  const [notice, setNotice] = useState<NotificationItem | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [reportMarkdown, setReportMarkdown] = useState<string | null>(null);
  const [analysisPaperId, setAnalysisPaperId] = useState("Set_23");
  const [exactThreshold, setExactThreshold] = useState(0.95);
  const [nearThreshold, setNearThreshold] = useState(0.8);
  const [semanticThreshold, setSemanticThreshold] = useState(0.62);
  const [analyzingPaper, setAnalyzingPaper] = useState(false);
  const [paperAnalyses, setPaperAnalyses] = useState<PaperLeakageAnalysisResponse[]>([]);
  const [activePaperAnalysis, setActivePaperAnalysis] =
    useState<PaperLeakageAnalysisResponse | null>(null);
  const [paperReportMarkdown, setPaperReportMarkdown] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    try {
      const [scansRes, analysesRes] = await Promise.allSettled([
        aiLeakApi.listScans(getIdToken),
        aiLeakApi.listPaperAnalyses(getIdToken),
      ]);
      if (scansRes.status === "fulfilled" && Array.isArray(scansRes.value)) {
        setCases((prev) => {
          const existingReview = new Map(prev.map((c) => [c.scan_id, c.humanReview]));
          return scansRes.value.map((item) => ({
            ...item,
            humanReview: existingReview.get(item.scan_id) ?? "pending_review",
          }));
        });
      }
      if (analysesRes.status === "fulfilled" && Array.isArray(analysesRes.value)) {
        setPaperAnalyses(analysesRes.value);
        if (analysesRes.value.length > 0 && !activePaperAnalysis) {
          setActivePaperAnalysis(analysesRes.value[0]);
        }
      }
    } catch {
      // Preserve UI cleanly if scans list unavailable during isolated component tests.
    }
  }, [getIdToken, activePaperAnalysis]);

  async function handleRunPaperAnalysis(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    setAnalyzingPaper(true);
    try {
      const res = await aiLeakApi.analyzePaperLeakage(
        {
          exam_id: examId.trim() || "EXAM-2026",
          paper_id: analysisPaperId.trim(),
          thresholds: {
            exact_threshold: exactThreshold,
            near_duplicate_threshold: nearThreshold,
            semantic_threshold: semanticThreshold,
          },
        },
        getIdToken
      );
      setActivePaperAnalysis(res);
      setPaperAnalyses((prev) => [res, ...prev.filter((a) => a.analysis_id !== res.analysis_id)]);
      setNotice({
        id: `pa-ok-${Date.now()}`,
        tone: "info",
        title: `Leakage Analysis Completed (${res.analysis_id})`,
        message: `Analyzed ${res.total_paper_questions} paper questions vs ${res.total_bank_questions} source bank items (${res.overall_overlap_percentage}% textual overlap).`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `pa-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setAnalyzingPaper(false);
    }
  }

  async function handleDownloadPaperAnalysisReport(analysisId: string) {
    setNotice(null);
    try {
      const doc = await aiLeakApi.getPaperAnalysisReport(analysisId, getIdToken);
      setPaperReportMarkdown(doc.markdown);
      if (typeof globalThis.Blob !== "undefined" && typeof URL.createObjectURL === "function") {
        const blob = new Blob([doc.markdown], { type: "text/markdown;charset=utf-8" });
        const href = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = href;
        link.download = `${analysisId}-leakage-report.md`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(href);
      }
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `pa-rep-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    }
  }

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  async function handleViewReport(scanId: string) {
    setNotice(null);
    try {
      const doc = await aiLeakApi.getScanReport(scanId, getIdToken);
      setSelectedScanId(scanId);
      setReportMarkdown(doc.markdown);
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `rep-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    }
  }

  async function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;

    setDocumentName(file.name);
    if (file.type === "application/pdf") {
      setMimeType("application/pdf");
    } else if (file.type === "image/png") {
      setMimeType("image/png");
    } else if (file.type === "image/jpeg") {
      setMimeType("image/jpeg");
    } else {
      setMimeType("text/plain");
    }

    const buffer = await file.arrayBuffer();
    const hash = await computeSha256Hex(buffer);
    if (hash) {
      setDocumentSha256(hash);
    }
    if (file.type === "text/plain" || file.name.toLowerCase().endsWith(".txt")) {
      const text = await file.text();
      setSuspectedText(text);
    }
  }

  async function handleSubmitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    if (!suspectedText.trim() && !documentSha256.trim()) {
      setNotice({
        id: `leak-val-${Date.now()}`,
        tone: "error",
        title: "Evidence Input Required",
        message: "Upload an Image/PDF/Text file or paste suspected leaked text.",
      });
      return;
    }

    setSubmitting(true);
    try {
      const report = await aiLeakApi.scanSuspectedLeak(
        {
          exam_id: examId.trim(),
          document_name: documentName.trim(),
          document_mime_type: mimeType,
          suspected_text: suspectedText.trim() || null,
          document_sha256: documentSha256.trim() || null,
          source_label: sourceLabel.trim() || null,
        },
        getIdToken
      );
      const nextCase: InvestigationCase = { ...report, humanReview: "pending_review" };
      setCases((prev) => [nextCase, ...prev]);
      setSelectedScanId(nextCase.scan_id);
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `leak-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setSubmitting(false);
    }
  }

  function updateHumanReview(scanId: string, status: HumanReviewStatus) {
    setCases((prev) =>
      prev.map((c) => (c.scan_id === scanId ? { ...c, humanReview: status } : c))
    );
  }

  const activeCase = useMemo(
    () => cases.find((c) => c.scan_id === selectedScanId) ?? cases[0] ?? null,
    [cases, selectedScanId]
  );

  const filteredCases = useMemo(() => {
    const q = caseSearch.trim().toLowerCase();
    if (!q) return cases;
    return cases.filter(
      (c) =>
        c.scan_id.toLowerCase().includes(q) ||
        c.document_name.toLowerCase().includes(q) ||
        c.exam_id.toLowerCase().includes(q)
    );
  }, [cases, caseSearch]);

  const caseColumns: DataColumn<InvestigationCase>[] = [
    { key: "scan", header: "Scan ID", className: "font-mono", render: (c) => c.scan_id },
    { key: "doc", header: "Document", render: (c) => c.document_name },
    {
      key: "status",
      header: "AI Status",
      render: (c) => (
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge label={c.investigation_status} tone="info" />
          {c.overall_risk && (
            <StatusBadge
              label={c.overall_risk}
              tone={
                c.overall_risk === "CRITICAL"
                  ? "danger"
                  : c.overall_risk === "HIGH"
                  ? "warning"
                  : "neutral"
              }
            />
          )}
        </div>
      ),
    },
    {
      key: "report",
      header: "Forensic Report",
      render: (c) => (
        <button
          type="button"
          onClick={() => void handleViewReport(c.scan_id)}
          className="inline-flex items-center gap-1 rounded border border-vault-border px-2 py-1 text-[11px] text-vault-neon hover:border-vault-neon/60 hover:bg-vault-surface"
        >
          <FileText className="h-3 w-3" />
          Report
        </button>
      ),
    },
    {
      key: "review",
      header: "Human Review",
      render: (c) => (
        <select
          aria-label={`Human review for ${c.scan_id}`}
          value={c.humanReview}
          onChange={(e) => updateHumanReview(c.scan_id, e.target.value as HumanReviewStatus)}
          className="rounded border border-vault-border bg-vault-bg px-2 py-1 text-[11px] text-white focus:border-vault-neon focus:outline-none"
        >
          <option value="pending_review">Pending Review</option>
          <option value="under_investigation">Under Investigation</option>
          <option value="corroborated">Corroborated</option>
          <option value="inconclusive_dismissed">Inconclusive / Dismissed</option>
        </select>
      ),
    },
  ];

  const matchColumns: DataColumn<LeakMatchItem>[] = [
    { key: "paper", header: "Paper ID", className: "font-mono", render: (m) => m.paper_id },
    { key: "qid", header: "Question ID", className: "font-mono", render: (m) => m.question_id ?? "—" },
    {
      key: "source",
      header: "Candidate Source",
      render: (m) => m.centre_id ?? m.candidate_source ?? "Unattributed",
    },
    {
      key: "sim",
      header: "Similarity",
      render: (m) => `${Math.round(m.similarity_score * 100)}%`,
    },
    {
      key: "conf",
      header: "Confidence / Uncertainty",
      render: (m) => {
        const confPct = Math.round(m.confidence_score * 100);
        const uncertaintyPct = 100 - confPct;
        return `${confPct}% (±${uncertaintyPct}% uncertainty)`;
      },
    },
  ];

  return (
    <AppShell title="Leak Investigation & Forensic Analysis">
      <div className="space-y-6">
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-950/25 p-4 text-xs text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold">Human Review Mandatory — No Automated Accusations</p>
            <p className="mt-0.5 text-amber-200/90">
              AI OCR, semantic similarity, and fingerprint matches are investigative leads only.
              Investigators must corroborate Evidence A, B, and C before taking disciplinary action.
            </p>
          </div>
        </div>

        {notice && <NotificationBanner item={notice} onDismiss={() => setNotice(null)} />}

        <div className="grid gap-4 lg:grid-cols-4">
          <div className="cv-card p-5 lg:col-span-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-vault-neon">
                Forensic Intelligence Console · Evidence Corroboration
              </span>
              <StatusBadge label="Human Gate Mandatory" tone="warning" />
            </div>
            <p className="mt-2 text-xs text-vault-muted">
              Correlate suspected leaks against watermark provenance and run source-bank overlap comparisons across exact, near-duplicate n-gram, and semantic cosine thresholds.
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-3">
              <DashboardCard
                title="Evidence A · Question Bank"
                value={activeCase ? `${activeCase.matches.length} Matches` : "0 Matches"}
                subtitle="Semantic & OCR question-bank correlation"
                badge={{ label: "AI Lead Only", tone: "info" }}
                icon={<FileSearch className="h-4 w-4" />}
              />
              <DashboardCard
                title="Evidence B · Exam Status"
                value={activeCase ? activeCase.exam_id : examId}
                subtitle="Checks whether exam was sealed vs released"
                badge={{ label: activeCase?.investigation_status ?? "Pending Scan", tone: "neutral" }}
                icon={<ScanLine className="h-4 w-4" />}
              />
              <DashboardCard
                title="Evidence C · Provenance"
                value={activeCase?.humanReview.replace("_", " ").toUpperCase() ?? "PENDING REVIEW"}
                subtitle="Timing, centre watermark & human sign-off"
                badge={{ label: "Human Gate Required", tone: "warning" }}
                icon={<ShieldAlert className="h-4 w-4" />}
              />
            </div>
          </div>

          <VaultTelemetryRing
            label={activePaperAnalysis ? "Paper Overlap Index" : "Scan Match Pressure"}
            valueText={
              activePaperAnalysis
                ? `${activePaperAnalysis.overall_overlap_percentage}%`
                : activeCase
                ? `${activeCase.matches.length}`
                : "0%"
            }
            subtitle={
              activePaperAnalysis
                ? `${activePaperAnalysis.exact_match_count} exact · ${activePaperAnalysis.near_duplicate_count} near-dup`
                : "Pending bank vs paper comparison"
            }
            percentage={
              activePaperAnalysis
                ? activePaperAnalysis.overall_overlap_percentage
                : activeCase
                ? Math.min(100, activeCase.matches.length * 10)
                : 0
            }
            tone={
              activePaperAnalysis
                ? activePaperAnalysis.exact_match_count > 0
                  ? "danger"
                  : activePaperAnalysis.overall_overlap_percentage > 15
                  ? "warning"
                  : "neon"
                : activeCase && activeCase.matches.length > 0
                ? "warning"
                : "neon"
            }
          />
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="cv-card p-5">
            <h2 className="text-sm font-semibold text-white">Submit Suspected Leak Report</h2>
            <p className="mt-1 text-xs text-vault-muted">
              Uploads Image, PDF, or Text metadata to <code className="font-mono text-vault-neon">POST /api/v1/ai-leak/scan</code>{" "}
              (Member 4).
            </p>

            <form onSubmit={(e) => void handleSubmitScan(e)} className="mt-4 space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="leak-exam" className="block text-xs font-medium text-slate-300">
                    Exam ID
                  </label>
                  <input
                    id="leak-exam"
                    type="text"
                    required
                    value={examId}
                    onChange={(e) => setExamId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="leak-mime" className="block text-xs font-medium text-slate-300">
                    Evidence Type
                  </label>
                  <select
                    id="leak-mime"
                    value={mimeType}
                    onChange={(e) => setMimeType(e.target.value as LeakDocumentMimeType)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  >
                    <option value="text/plain">Text / Transcript</option>
                    <option value="application/pdf">PDF Document</option>
                    <option value="image/png">PNG Image</option>
                    <option value="image/jpeg">JPEG Image</option>
                  </select>
                </div>
              </div>

              <div>
                <label htmlFor="leak-file" className="block text-xs font-medium text-slate-300">
                  Upload Evidence File (Image / PDF / Text)
                </label>
                <input
                  id="leak-file"
                  type="file"
                  accept=".txt,.pdf,.png,.jpg,.jpeg"
                  onChange={(e) => void handleFileChange(e)}
                  className="mt-1 block w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border file:border-vault-border file:bg-vault-surface file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-vault-neon hover:file:border-vault-neon/50"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="leak-doc" className="block text-xs font-medium text-slate-300">
                    Document Name
                  </label>
                  <input
                    id="leak-doc"
                    type="text"
                    required
                    value={documentName}
                    onChange={(e) => setDocumentName(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="leak-src" className="block text-xs font-medium text-slate-300">
                    Source Channel Label
                  </label>
                  <input
                    id="leak-src"
                    type="text"
                    value={sourceLabel}
                    onChange={(e) => setSourceLabel(e.target.value)}
                    placeholder="e.g. anonymous-tip-01"
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="leak-text" className="block text-xs font-medium text-slate-300">
                  Suspected Text / OCR Input
                </label>
                <textarea
                  id="leak-text"
                  rows={3}
                  value={suspectedText}
                  onChange={(e) => setSuspectedText(e.target.value)}
                  placeholder="Paste suspected leaked text or rely on uploaded document SHA-256..."
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="cv-btn-primary px-4 py-2 text-xs disabled:opacity-50"
              >
                {submitting ? "Submitting Scan..." : "Submit Leak Investigation Scan"}
              </button>
            </form>
          </section>

          <section className="space-y-3">
            <SearchFilterBar
              searchQuery={caseSearch}
              onSearchChange={setCaseSearch}
              searchPlaceholder="Search investigation cases..."
            />
            <DataTable
              columns={caseColumns}
              rows={filteredCases}
              rowKey={(c) => c.scan_id}
              emptyTitle="No investigation cases yet"
              emptyDescription="Submitted leak reports and OCR processing status will appear here."
            />
          </section>
        </div>

        <section className="space-y-3">
          <h2 className="text-sm font-semibold text-white">
            Candidate Question Matches &amp; Confidence Indicators
          </h2>
          <DataTable
            columns={matchColumns}
            rows={activeCase?.matches ?? []}
            rowKey={(m) => `${m.paper_id}-${m.question_id ?? m.matched_fingerprint ?? "match"}`}
            emptyTitle="No candidate matches loaded"
            emptyDescription="AI similarity and fingerprint match candidates from Member 4 will appear here."
          />

          {activeCase?.recommendations && activeCase.recommendations.length > 0 && (
            <div className="cv-card p-4 text-xs text-slate-200">
              <p className="font-semibold text-white">Investigation Recommendations</p>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-300">
                {activeCase.recommendations.map((rec) => (
                  <li key={rec}>{rec}</li>
                ))}
              </ul>
            </div>
          )}

          {reportMarkdown && (
            <div className="cv-card p-4">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold text-vault-neon">Forensic Investigation Report (Markdown)</p>
                <button
                  type="button"
                  onClick={() => setReportMarkdown(null)}
                  className="text-xs text-vault-muted hover:text-white"
                >
                  Close
                </button>
              </div>
              <pre className="mt-2 whitespace-pre-wrap font-mono text-[11px] text-slate-200">{reportMarkdown}</pre>
            </div>
          )}
        </section>

        <section className="cv-card space-y-4 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Question Paper vs Source Bank Leakage Analysis
              </h2>
              <p className="text-xs text-vault-muted">
                Compares generated/archive paper questions against the source question bank via{" "}
                <code className="font-mono text-vault-neon">POST /api/v1/ai-leak/analyze-paper</code>. Conceptual similarity is separated
                from textual overlap and never treated as standalone proof.
              </p>
            </div>
            {activePaperAnalysis && (
              <button
                type="button"
                onClick={() => void handleDownloadPaperAnalysisReport(activePaperAnalysis.analysis_id)}
                className="cv-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <FileText className="h-3.5 w-3.5" />
                Download Leakage Report (.md)
              </button>
            )}
          </div>

          <form
            onSubmit={(e) => void handleRunPaperAnalysis(e)}
            className="grid gap-3 sm:grid-cols-5 sm:items-end"
          >
            <div>
              <label htmlFor="pa-paper-id" className="block text-xs font-medium text-slate-300">
                Paper / Set ID
              </label>
              <input
                id="pa-paper-id"
                type="text"
                required
                value={analysisPaperId}
                onChange={(e) => setAnalysisPaperId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="pa-exact" className="block text-xs font-medium text-slate-300">
                Exact Threshold
              </label>
              <input
                id="pa-exact"
                type="number"
                step="0.01"
                min="0.70"
                max="1.00"
                value={exactThreshold}
                onChange={(e) => setExactThreshold(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="pa-near" className="block text-xs font-medium text-slate-300">
                Near-Dup Threshold
              </label>
              <input
                id="pa-near"
                type="number"
                step="0.01"
                min="0.50"
                max="0.99"
                value={nearThreshold}
                onChange={(e) => setNearThreshold(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="pa-sem" className="block text-xs font-medium text-slate-300">
                Semantic Threshold
              </label>
              <input
                id="pa-sem"
                type="number"
                step="0.01"
                min="0.30"
                max="0.95"
                value={semanticThreshold}
                onChange={(e) => setSemanticThreshold(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={analyzingPaper}
              className="cv-btn-primary px-3.5 py-2 text-xs disabled:opacity-50"
            >
              {analyzingPaper ? "Analyzing Paper..." : "Analyze Paper Against Bank"}
            </button>
          </form>

          {activePaperAnalysis && (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-4">
                <DashboardCard
                  title="Textual Overlap"
                  value={`${activePaperAnalysis.overall_overlap_percentage}%`}
                  subtitle={`Exact + Near-Dup / ${activePaperAnalysis.total_paper_questions} Qs`}
                  badge={{ label: activePaperAnalysis.paper_id, tone: "info" }}
                />
                <DashboardCard
                  title="Exact Matches"
                  value={`${activePaperAnalysis.exact_match_percentage}%`}
                  subtitle={`${activePaperAnalysis.exact_match_count} exact stem(s)`}
                  badge={{
                    label: activePaperAnalysis.exact_match_count > 0 ? "Review Required" : "Clean",
                    tone: activePaperAnalysis.exact_match_count > 0 ? "danger" : "success",
                  }}
                />
                <DashboardCard
                  title="Near-Duplicates"
                  value={`${activePaperAnalysis.near_duplicate_percentage}%`}
                  subtitle={`${activePaperAnalysis.near_duplicate_count} high n-gram overlaps`}
                  badge={{ label: "Textual Overlap", tone: "warning" }}
                />
                <DashboardCard
                  title="Semantic Only"
                  value={`${activePaperAnalysis.semantic_similarity_percentage}%`}
                  subtitle={`${activePaperAnalysis.semantic_similarity_count} conceptual matches (Non-proof)`}
                  badge={{ label: `Bank: ${activePaperAnalysis.total_bank_questions}`, tone: "neutral" }}
                />
              </div>

              <div className="rounded-lg border border-vault-border bg-vault-bg/80 p-3 text-[11px] text-slate-300">
                <p>
                  <strong>Denominator:</strong> {activePaperAnalysis.denominator_definition}
                </p>
                <p className="mt-1 text-vault-muted">{activePaperAnalysis.evaluation_disclaimer}</p>
              </div>

              <DataTable
                columns={[
                  { key: "topic", header: "Topic", render: (t) => t.topic },
                  { key: "cnt", header: "Paper Qs", render: (t) => t.paper_questions_count },
                  { key: "ex", header: "Exact", render: (t) => t.exact_count },
                  { key: "nd", header: "Near-Dup", render: (t) => t.near_duplicate_count },
                  { key: "sm", header: "Semantic Only", render: (t) => t.semantic_count },
                  { key: "pct", header: "Overlap %", render: (t) => `${t.overlap_percentage}%` },
                ]}
                rows={activePaperAnalysis.topic_breakdown}
                rowKey={(t) => t.topic}
                emptyTitle="No topic breakdown available"
                emptyDescription="Topic-wise overlap statistics appear after analysis."
              />

              <DataTable
                columns={[
                  { key: "qnum", header: "Q#", render: (e) => `Q${e.question_number}` },
                  { key: "topic", header: "Topic", render: (e) => e.topic },
                  {
                    key: "cat",
                    header: "Category",
                    render: (e) => (
                      <StatusBadge
                        label={e.match_category}
                        tone={
                          e.match_category === "exact_match"
                            ? "danger"
                            : e.match_category === "near_duplicate"
                            ? "warning"
                            : e.match_category === "semantic_similarity"
                            ? "info"
                            : "success"
                        }
                      />
                    ),
                  },
                  {
                    key: "scores",
                    header: "Cosine / N-Gram",
                    render: (e) => `${Math.round(e.similarity_score * 100)}% / ${Math.round(e.ngram_overlap_score * 100)}%`,
                  },
                  {
                    key: "src",
                    header: "Source Question",
                    className: "font-mono",
                    render: (e) =>
                      e.matched_source_question_id
                        ? `${e.matched_source_set_id ?? "BANK"}:${e.matched_source_question_id}`
                        : "—",
                  },
                ]}
                rows={activePaperAnalysis.question_evidence.slice(0, 20)}
                rowKey={(e) => `${e.question_number}-${e.question_id}`}
                emptyTitle="No question evidence rows"
                emptyDescription="Per-question bank comparison evidence appears here."
              />
            </div>
          )}

          {paperAnalyses.length > 1 && (
            <p className="text-[11px] text-slate-400">
              Saved analyses in session/database: {paperAnalyses.map((a) => a.analysis_id).join(", ")}
            </p>
          )}

          {paperReportMarkdown && (
            <div className="cv-card p-4">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold text-vault-neon">
                  Generated-Paper Leakage Analysis Report
                </p>
                <button
                  type="button"
                  onClick={() => setPaperReportMarkdown(null)}
                  className="text-xs text-vault-muted hover:text-white"
                >
                  Close
                </button>
              </div>
              <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-slate-200">
                {paperReportMarkdown}
              </pre>
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
