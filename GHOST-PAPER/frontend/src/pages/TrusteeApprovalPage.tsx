import { useCallback, useEffect, useState, type FormEvent } from "react";
import { CheckCircle2, EyeOff, KeyRound, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { AppShell } from "../components/AppShell";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DashboardCard } from "../components/DashboardCard";
import { DataTable, type DataColumn } from "../components/DataTable";
import { VaultTelemetryRing } from "../components/SecurityVisualizations";
import { LoadingState, NotificationBanner, type NotificationItem } from "../components/StateNotice";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { formatApiError } from "../services/apiClient";
import { paperEngineApi } from "../services/paperEngineApi";
import { securityApi } from "../services/securityApi";
import {
  ECOSYSTEM_CONSTRAINTS,
  type PaperMetadataResponse,
  type PendingApprovalPaperItem,
  type QuorumStatusResponse,
  type ReleaseAuthorizationResponse,
  type TrusteeDecisionItem,
} from "../types/api";
import { USER_ROLES } from "../types/roles";

function statusTone(
  status: PendingApprovalPaperItem["status"]
): "success" | "warning" | "danger" | "info" | "neutral" {
  switch (status) {
    case "released":
    case "quorum_met":
      return "success";
    case "pending_approvals":
      return "warning";
    case "rejected":
      return "danger";
    case "sealed":
    default:
      return "info";
  }
}

export function TrusteeApprovalPage() {
  const { user, getIdToken } = useAuth();
  const [paperId, setPaperId] = useState("Set_23");
  const [examId, setExamId] = useState("EXAM-2026-CS101");
  const [decision, setDecision] = useState<boolean>(true);
  const [reason, setReason] = useState("");
  const [pendingPapers, setPendingPapers] = useState<PendingApprovalPaperItem[]>([]);
  const [quorum, setQuorum] = useState<QuorumStatusResponse | null>(null);
  const [paperMetadata, setPaperMetadata] = useState<PaperMetadataResponse | null>(null);
  const [metadataUnavailableMsg, setMetadataUnavailableMsg] = useState<string | null>(null);
  const [releaseAuth, setReleaseAuth] = useState<ReleaseAuthorizationResponse | null>(null);
  const [history, setHistory] = useState<TrusteeDecisionItem[]>([]);
  const [notice, setNotice] = useState<NotificationItem | null>(null);
  const [loadingQueue, setLoadingQueue] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const isTrustee = user?.role === USER_ROLES.TRUSTEE;
  const isSuperAdmin = user?.role === USER_ROLES.SUPER_ADMIN;

  const loadSafeMetadata = useCallback(
    async (targetPaperId: string) => {
      if (!targetPaperId.trim()) return;
      setMetadataUnavailableMsg(null);
      try {
        const meta = await paperEngineApi.getPaperMetadata(targetPaperId.trim(), getIdToken);
        setPaperMetadata(meta);
      } catch (err) {
        setPaperMetadata(null);
        const formatted = formatApiError(err);
        setMetadataUnavailableMsg(formatted.message);
      }
    },
    [getIdToken]
  );

  const loadTrusteeWorkspace = useCallback(async () => {
    setLoadingQueue(true);
    try {
      const [pendingRes, decisionsRes] = await Promise.all([
        securityApi.listPendingApprovals(getIdToken),
        isTrustee ? securityApi.getMyDecisions(getIdToken) : Promise.resolve(null),
      ]);
      setPendingPapers(pendingRes.papers);
      if (decisionsRes) {
        setHistory(decisionsRes.decisions);
      }
      if (pendingRes.papers.length > 0) {
        const currentMatch =
          pendingRes.papers.find((p) => p.paper_id === paperId) ?? pendingRes.papers[0];
        setPaperId(currentMatch.paper_id);
        setExamId(currentMatch.exam_id);
        setQuorum({
          paper_id: currentMatch.paper_id,
          exam_id: currentMatch.exam_id,
          required_approvals: currentMatch.required_approvals,
          current_approvals: currentMatch.current_approvals,
          distinct_trustee_ids: currentMatch.distinct_trustee_ids,
          quorum_met: currentMatch.quorum_met,
          status: currentMatch.status,
        });
        await loadSafeMetadata(currentMatch.paper_id);
      }
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `init-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingQueue(false);
    }
  }, [getIdToken, isTrustee, loadSafeMetadata, paperId]);

  useEffect(() => {
    void loadTrusteeWorkspace();
  }, [loadTrusteeWorkspace]);

  async function handleSelectPaper(item: PendingApprovalPaperItem) {
    setPaperId(item.paper_id);
    setExamId(item.exam_id);
    setReleaseAuth(null);
    setQuorum({
      paper_id: item.paper_id,
      exam_id: item.exam_id,
      required_approvals: item.required_approvals,
      current_approvals: item.current_approvals,
      distinct_trustee_ids: item.distinct_trustee_ids,
      quorum_met: item.quorum_met,
      status: item.status,
    });
    await loadSafeMetadata(item.paper_id);
  }

  async function handleRefreshQuorum() {
    setBusy(true);
    setNotice(null);
    try {
      const [res] = await Promise.all([
        securityApi.getQuorumStatus(paperId.trim(), getIdToken),
        loadSafeMetadata(paperId.trim()),
      ]);
      setQuorum(res);
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `q-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleSealPaper() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await securityApi.sealPaper(
        {
          paper_id: paperId.trim(),
          exam_id: examId.trim(),
          quorum_threshold: ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM,
          total_trustees: ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES,
        },
        getIdToken
      );
      setQuorum(res);
      setNotice({
        id: `seal-ok-${Date.now()}`,
        tone: "success",
        title: "Paper Sealed in Vault",
        message: `${res.paper_id} sealed (requires ${res.required_approvals} distinct trustee approvals).`,
      });
      await loadTrusteeWorkspace();
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `seal-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  function handlePreSubmitVote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    if (!decision && reason.trim().length < 3) {
      setNotice({
        id: `reason-err-${Date.now()}`,
        tone: "error",
        title: "Rejection Reason Required",
        message:
          "Provide a clear rejection reason (minimum 3 characters) before submitting a rejection.",
      });
      return;
    }
    setConfirmOpen(true);
  }

  async function handleConfirmApproval() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await securityApi.submitTrusteeApproval(
        {
          paper_id: paperId.trim(),
          exam_id: examId.trim(),
          approved: decision,
          reason: reason.trim() || null,
        },
        getIdToken
      );
      setQuorum(res);
      setReason("");
      setNotice({
        id: `app-ok-${Date.now()}`,
        tone: decision ? "success" : "warning",
        title: decision ? "Trustee Approval Recorded" : "Trustee Rejection Recorded",
        message: `Paper ${res.paper_id}: ${res.current_approvals}/${res.required_approvals} approvals (${res.status}).`,
      });
      await loadTrusteeWorkspace();
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `app-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
      setConfirmOpen(false);
    }
  }

  async function handleAuthorizeRelease() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await securityApi.authorizeRelease(paperId.trim(), getIdToken);
      setReleaseAuth(res);
      setNotice({
        id: `rel-ok-${Date.now()}`,
        tone: "success",
        title: "Paper Release Authorized",
        message: `Released ${res.paper_id} with audit hash ${res.audit_hash?.slice(0, 12) ?? "verified"}.`,
      });
      await loadTrusteeWorkspace();
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `rel-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  const pendingColumns: DataColumn<PendingApprovalPaperItem>[] = [
    {
      key: "paper",
      header: "Paper ID",
      className: "font-mono",
      render: (p) => (
        <button
          type="button"
          onClick={() => void handleSelectPaper(p)}
          className="text-left font-semibold text-[#00F56A] hover:underline"
        >
          {p.paper_id}
        </button>
      ),
    },
    { key: "exam", header: "Exam ID", className: "font-mono", render: (p) => p.exam_id },
    {
      key: "progress",
      header: "Quorum",
      render: (p) => `${p.current_approvals} / ${p.required_approvals} (of ${p.total_trustees})`,
    },
    {
      key: "status",
      header: "State",
      render: (p) => <StatusBadge label={p.status} tone={statusTone(p.status)} />,
    },
    {
      key: "my_vote",
      header: "My Vote",
      render: (p) =>
        p.my_decision ? (
          <StatusBadge
            label={p.my_decision.approved ? "Approved" : "Rejected"}
            tone={p.my_decision.approved ? "success" : "danger"}
          />
        ) : (
          <span className="text-xs text-[#A0A0A0]">Pending</span>
        ),
    },
  ];

  const historyColumns: DataColumn<TrusteeDecisionItem>[] = [
    { key: "ts", header: "Decided (UTC)", className: "font-mono", render: (h) => h.decided_at_utc },
    { key: "paper", header: "Paper ID", className: "font-mono", render: (h) => h.paper_id },
    { key: "exam", header: "Exam ID", className: "font-mono", render: (h) => h.exam_id },
    {
      key: "decision",
      header: "My Decision",
      render: (h) => (
        <StatusBadge
          label={h.approved ? "Approved" : "Rejected"}
          tone={h.approved ? "success" : "danger"}
        />
      ),
    },
    { key: "reason", header: "Reason / Note", render: (h) => h.reason ?? "—" },
    { key: "status", header: "Paper Status", render: (h) => h.paper_status },
  ];

  const selectedPending = pendingPapers.find((p) => p.paper_id === paperId) ?? null;
  const alreadyVotedSelected = Boolean(selectedPending?.my_decision);
  const required = quorum?.required_approvals ?? ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM;
  const current = quorum?.current_approvals ?? 0;
  const progressPct = Math.min(100, Math.round((current / required) * 100));

  return (
    <AppShell title="Trustee Approval & Security Governance">
      <div className="space-y-6">
        <div className="flex items-start gap-3 rounded-2xl border border-[#00F56A]/35 bg-[#123D2B]/30 p-4 text-xs text-white">
          <EyeOff className="mt-0.5 h-4 w-4 shrink-0 text-[#00F56A]" />
          <div>
            <p className="font-semibold">Restricted Metadata Visibility</p>
            <p className="mt-0.5 text-[#A0A0A0]">
              Trustees only inspect sealed paper metadata, cryptographic hashes, and quorum counts.
              Decrypted examination content, answer keys, and AES-256-GCM keys never leave the
              backend.
            </p>
          </div>
        </div>

        {notice && <NotificationBanner item={notice} onDismiss={() => setNotice(null)} />}

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <DashboardCard
            title="Quorum Progress"
            value={`${current} / ${required}`}
            subtitle={`Min ${ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM} of ${ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES} distinct trustees`}
            badge={{
              label: quorum?.quorum_met ? "Quorum Met" : "Pending Approvals",
              tone: quorum?.quorum_met ? "success" : "warning",
            }}
            icon={<KeyRound className="h-4 w-4" />}
          >
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#050505] ring-1 ring-[#22332A]">
              <div
                className="h-full bg-[#00F56A] transition-all duration-500"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </DashboardCard>

          <DashboardCard
            title="Vault Integrity"
            value="AES-256-GCM"
            subtitle="AAD-bound sealed DEK · 3-of-5 Shamir shares"
            badge={{ label: quorum?.status ?? "Awaiting Selection", tone: "info" }}
            icon={<Lock className="h-4 w-4" />}
          />

          <DashboardCard
            title="Release Authorization"
            value={
              releaseAuth?.authorized || quorum?.status === "released"
                ? "AUTHORIZED"
                : quorum?.status === "rejected"
                ? "REJECTED"
                : "LOCKED"
            }
            subtitle={
              releaseAuth?.released_at_utc
                ? `Released: ${releaseAuth.released_at_utc}`
                : "Requires 3 distinct trustee approvals"
            }
            badge={{
              label:
                releaseAuth?.authorized || quorum?.status === "released"
                  ? "Released"
                  : quorum?.status === "rejected"
                  ? "Blocked"
                  : "Gated",
              tone:
                releaseAuth?.authorized || quorum?.status === "released"
                  ? "success"
                  : quorum?.status === "rejected"
                  ? "danger"
                  : "neutral",
            }}
            icon={<ShieldCheck className="h-4 w-4" />}
          />

          <VaultTelemetryRing
            label="Consensus Ring"
            valueText={`${progressPct}%`}
            subtitle={`${current} of ${required} distinct approvals collected`}
            percentage={progressPct}
            tone={quorum?.status === "rejected" ? "danger" : "neon"}
          />
        </div>

        <section className="cv-card space-y-3 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Papers Awaiting Trustee Governance
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Select a sealed paper below to inspect safe metadata and record your binding decision.
              </p>
            </div>
            <button
              type="button"
              disabled={loadingQueue}
              onClick={() => void loadTrusteeWorkspace()}
              className="cv-btn-secondary px-3 py-1.5"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingQueue ? "animate-spin" : ""}`} />
              {loadingQueue ? "Refreshing..." : "Refresh Queue"}
            </button>
          </div>
          {loadingQueue && pendingPapers.length === 0 ? (
            <LoadingState message="Loading sealed papers awaiting approval..." />
          ) : (
            <DataTable
              columns={pendingColumns}
              rows={pendingPapers}
              rowKey={(p) => `${p.paper_id}-${p.exam_id}`}
              emptyTitle="No papers sealed for trustee review"
              emptyDescription="A Question Setter or Super Admin must seal a generated or archive paper via /api/v1/security/seal first."
            />
          )}
        </section>

        <section className="cv-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-white">Safe Paper Metadata ({paperId})</h2>
            <StatusBadge
              label={
                paperMetadata
                  ? paperMetadata.validation_valid
                    ? "Validation Passed"
                    : "Structural Gaps Reported"
                  : "Vault Record Only"
              }
              tone={paperMetadata?.validation_valid ? "success" : "neutral"}
            />
          </div>
          {paperMetadata ? (
            <div className="mt-3 grid gap-3 text-xs sm:grid-cols-4">
              <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3">
                <p className="text-[#A0A0A0]">Source Type</p>
                <p className="mt-1 font-semibold uppercase text-white">{paperMetadata.source}</p>
              </div>
              <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3">
                <p className="text-[#A0A0A0]">Questions / Topics</p>
                <p className="mt-1 font-semibold text-white">
                  {paperMetadata.question_count} Qs · {paperMetadata.topics_count} topics
                </p>
              </div>
              <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3">
                <p className="text-[#A0A0A0]">Student Paper SHA-256</p>
                <p className="mt-1 truncate font-mono text-[#00F56A]">
                  {paperMetadata.paper_sha256}
                </p>
              </div>
              <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3">
                <p className="text-[#A0A0A0]">Answer Key Separation</p>
                <p className="mt-1 font-semibold text-[#00F56A]">
                  {paperMetadata.has_answer_key ? "Stored Confidentially" : "None"}
                </p>
              </div>
            </div>
          ) : (
            <p className="mt-2 text-xs text-[#A0A0A0]">
              {metadataUnavailableMsg ??
                "Select a sealed paper or refresh to view non-secret metadata."}
            </p>
          )}
        </section>

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="cv-card p-5">
            <h2 className="text-sm font-semibold text-white">Submit Trustee Decision</h2>
            <p className="mt-1 text-xs text-[#A0A0A0]">
              Bound server-side to authenticated UID (<code>{user?.uid ?? "unauthenticated"}</code>).
              Duplicate votes and non-trustee roles are rejected on backend.
            </p>

            {alreadyVotedSelected && selectedPending?.my_decision && (
              <div className="mt-3 flex items-center gap-2 rounded-xl border border-[#00F56A]/45 bg-[#123D2B]/40 px-3 py-2 text-xs text-white">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-[#00F56A]" />
                <span>
                  You already recorded:{" "}
                  <strong>{selectedPending.my_decision.approved ? "Approved" : "Rejected"}</strong>{" "}
                  ({selectedPending.my_decision.decided_at_utc}).
                </span>
              </div>
            )}

            <form onSubmit={handlePreSubmitVote} className="mt-4 space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="t-paper" className="block text-xs font-medium text-[#A0A0A0]">
                    Paper ID
                  </label>
                  <input
                    id="t-paper"
                    type="text"
                    required
                    value={paperId}
                    onChange={(e) => setPaperId(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="t-exam" className="block text-xs font-medium text-[#A0A0A0]">
                    Exam ID
                  </label>
                  <input
                    id="t-exam"
                    type="text"
                    required
                    value={examId}
                    onChange={(e) => setExamId(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <span className="block text-xs font-medium text-[#A0A0A0]">Decision</span>
                <div className="mt-1.5 flex gap-3">
                  <button
                    type="button"
                    onClick={() => setDecision(true)}
                    className={`rounded-xl border px-3.5 py-2 text-xs font-semibold transition-all ${
                      decision
                        ? "border-[#00F56A] bg-[#123D2B]/65 text-[#00F56A] shadow-neon-sm"
                        : "border-[#22332A] bg-[#050505] text-[#A0A0A0]"
                    }`}
                  >
                    Approve Release
                  </button>
                  <button
                    type="button"
                    onClick={() => setDecision(false)}
                    className={`rounded-xl border px-3.5 py-2 text-xs font-semibold transition-all ${
                      !decision
                        ? "border-rose-500/70 bg-rose-950/50 text-rose-300"
                        : "border-[#22332A] bg-[#050505] text-[#A0A0A0]"
                    }`}
                  >
                    Reject / Hold
                  </button>
                </div>
              </div>
              <div>
                <label htmlFor="t-reason" className="block text-xs font-medium text-[#A0A0A0]">
                  {decision ? "Audit Note (Optional)" : "Rejection Reason (Required)"}
                </label>
                <textarea
                  id="t-reason"
                  rows={2}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder={
                    decision
                      ? "Justification recorded in tamper-evident audit log..."
                      : "Specify anomaly or hold reason (minimum 3 characters)..."
                  }
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={busy || !isTrustee || alreadyVotedSelected}
                className="cv-btn-primary"
              >
                {!isTrustee
                  ? "Trustee Role Required to Vote"
                  : alreadyVotedSelected
                  ? "Vote Already Submitted"
                  : "Submit Trustee Vote"}
              </button>
            </form>
          </section>

          <section className="cv-card space-y-4 p-5">
            <div>
              <h2 className="text-sm font-semibold text-white">Security &amp; Release Controls</h2>
              <p className="mt-1 text-xs text-[#A0A0A0]">
                Inspect live backend quorum counts or trigger release once 3 distinct trustees
                approve.
              </p>
            </div>
            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRefreshQuorum()}
                className="cv-btn-secondary"
              >
                Check Quorum Status
              </button>
              {isSuperAdmin && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSealPaper()}
                  className="cv-btn-secondary border-[#00F56A]/45 text-[#00F56A]"
                >
                  Seal Paper in Vault
                </button>
              )}
              <button
                type="button"
                disabled={
                  busy ||
                  !quorum?.quorum_met ||
                  quorum.status === "released" ||
                  quorum.status === "rejected"
                }
                onClick={() => void handleAuthorizeRelease()}
                className="cv-btn-primary"
              >
                Authorize Release
              </button>
            </div>

            <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3.5 text-xs text-[#A0A0A0]">
              <p className="font-semibold text-white">Distinct Trustee Approvals Recorded</p>
              {quorum && quorum.distinct_trustee_ids.length > 0 ? (
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-[#00F56A]">
                  {quorum.distinct_trustee_ids.map((id) => (
                    <li key={id}>{id}</li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-[#A0A0A0]">
                  No distinct trustee votes returned yet from <code>/api/v1/security/quorum</code>.
                </p>
              )}
            </div>
          </section>
        </div>

        <DataTable
          columns={historyColumns}
          rows={history}
          rowKey={(h) => `${h.decided_at_utc}-${h.paper_id}`}
          emptyTitle="No previous trustee decisions recorded for your account"
          emptyDescription="Decisions submitted under your trustee UID are fetched from /api/v1/security/decisions/me."
        />
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title={decision ? "Confirm Trustee Approval" : "Confirm Trustee Rejection"}
        description={`Record "${decision ? "APPROVE" : "REJECT"}" for paper ${paperId} (${examId})?`}
        tone={decision ? "primary" : "danger"}
        confirmLabel={decision ? "Approve" : "Reject"}
        busy={busy}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={() => void handleConfirmApproval()}
      />
    </AppShell>
  );
}
