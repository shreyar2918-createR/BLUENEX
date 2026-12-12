import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Bell, Building2, Download, FileCheck2, KeyRound, RefreshCw, ShieldCheck } from "lucide-react";
import { AppShell } from "../components/AppShell";
import { DashboardCard } from "../components/DashboardCard";
import { DataTable, type DataColumn } from "../components/DataTable";
import { LoadingState, NotificationBanner, type NotificationItem } from "../components/StateNotice";
import { VaultTelemetryRing } from "../components/SecurityVisualizations";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { formatApiError } from "../services/apiClient";
import { offlineApi } from "../services/offlineApi";
import {
  ECOSYSTEM_CONSTRAINTS,
  type CentreExamAssignmentItem,
  type CentreNotificationItem,
  type CentrePaperDownloadResponse,
  type CentreReleaseVerdictResponse,
  type OfflineBundleManifest,
} from "../types/api";
import { USER_ROLES } from "../types/roles";

function getBase64DecodedByteLength(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) return 0;
  try {
    const binary = atob(trimmed);
    return binary.length;
  } catch {
    return null;
  }
}

function examStatusTone(
  status: CentreExamAssignmentItem["exam_status"]
): "info" | "success" | "warning" | "danger" | "neutral" {
  switch (status) {
    case "active":
    case "ready":
      return "success";
    case "scheduled":
      return "info";
    case "completed":
      return "neutral";
    case "cancelled":
      return "danger";
  }
}

export function ExaminationCentrePage() {
  const { user, getIdToken } = useAuth();
  const isCentreRole = user?.role === USER_ROLES.EXAMINATION_CENTRE;
  const boundCentreId = user?.centreId ?? null;

  const [centreId, setCentreId] = useState(boundCentreId ?? "CENTRE-001");
  const [paperId, setPaperId] = useState("Set_23");
  const [examId, setExamId] = useState("EXAM-2026-CS101");

  const [loadingDashboard, setLoadingDashboard] = useState(false);
  const [assignedExams, setAssignedExams] = useState<CentreExamAssignmentItem[]>([]);
  const [notifications, setNotifications] = useState<CentreNotificationItem[]>([]);
  const [downloadedPaper, setDownloadedPaper] = useState<CentrePaperDownloadResponse | null>(null);
  const [bundleManifest, setBundleManifest] = useState<OfflineBundleManifest | null>(null);

  const [bundleId, setBundleId] = useState("BUNDLE-2026-001");
  const [signedPayloadB64, setSignedPayloadB64] = useState("");
  const [challengeNonce, setChallengeNonce] = useState("");
  const [signatureB64, setSignatureB64] = useState("");
  const [verdictHistory, setVerdictHistory] = useState<CentreReleaseVerdictResponse[]>([]);
  const [notice, setNotice] = useState<NotificationItem | null>(null);
  const [busy, setBusy] = useState(false);

  const effectiveCentreId = isCentreRole && boundCentreId ? boundCentreId : centreId.trim();

  useEffect(() => {
    if (isCentreRole && boundCentreId) {
      setCentreId(boundCentreId);
    }
  }, [isCentreRole, boundCentreId]);

  const loadCentreDashboard = useCallback(async () => {
    setLoadingDashboard(true);
    try {
      const targetCentre = isCentreRole ? boundCentreId : centreId.trim() || null;
      const res = await offlineApi.getCentreDashboard(targetCentre, getIdToken);
      setAssignedExams(res.assigned_exams);
      setNotifications(res.notifications);
      if (res.recent_verifications.length > 0) {
        setVerdictHistory(res.recent_verifications);
      }
      if (res.assigned_exams.length > 0) {
        const preferred =
          res.assigned_exams.find((e) => e.paper_released) ?? res.assigned_exams[0];
        setExamId(preferred.exam_id);
        if (preferred.paper_id) {
          setPaperId(preferred.paper_id);
        }
      }
    } catch {
      // Keep page interactive if backend dashboard is offline or no centre_id filter selected yet
    } finally {
      setLoadingDashboard(false);
    }
  }, [isCentreRole, boundCentreId, centreId, getIdToken]);

  useEffect(() => {
    void loadCentreDashboard();
  }, [loadCentreDashboard]);

  const decodedPayloadBytes = useMemo(
    () => getBase64DecodedByteLength(signedPayloadB64),
    [signedPayloadB64]
  );

  async function handleDownloadPaper(targetPaperId: string) {
    setBusy(true);
    setNotice(null);
    try {
      const res = await offlineApi.downloadCentrePaper(
        targetPaperId.trim(),
        effectiveCentreId,
        getIdToken
      );
      setDownloadedPaper(res);
      setNotice({
        id: `dl-ok-${Date.now()}`,
        tone: "success",
        title: "Watermarked Student Paper Retrieved",
        message: `Delivered ${res.question_count} questions for ${res.paper_id} (${res.centre_id}). Answer keys excluded.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `dl-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestBundle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const manifest = await offlineApi.requestBundleManifest(
        {
          paper_id: paperId.trim(),
          exam_id: examId.trim(),
          centre_id: effectiveCentreId,
        },
        getIdToken
      );
      setBundleManifest(manifest);
      setBundleId(manifest.bundle_id);
      setSignedPayloadB64(manifest.signed_payload_b64);
      setSignatureB64(manifest.signature_b64);
      setNotice({
        id: `bnd-ok-${Date.now()}`,
        tone: "success",
        title: "Offline Release Bundle Issued",
        message: `Signed ${manifest.payload_byte_length}-byte authorization issued for ${manifest.centre_id}.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `bnd-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyRelease(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);

    if (decodedPayloadBytes === null) {
      setNotice({
        id: `b64-err-${Date.now()}`,
        tone: "error",
        title: "Invalid Base64 Payload",
        message: "Signed payload must be valid base64.",
      });
      return;
    }
    if (
      decodedPayloadBytes < 1 ||
      decodedPayloadBytes > ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES
    ) {
      setNotice({
        id: `len-err-${Date.now()}`,
        tone: "error",
        title: "Payload Size Violation",
        message: `Offline authorization payload must be 1–${ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES} bytes (got ${decodedPayloadBytes} bytes).`,
      });
      return;
    }

    setBusy(true);
    try {
      const verdict = await offlineApi.verifyCentreRelease(
        {
          bundle_id: bundleId.trim(),
          centre_id: effectiveCentreId,
          signed_payload_b64: signedPayloadB64.trim(),
          challenge_nonce: challengeNonce.trim(),
          signature_b64: signatureB64.trim(),
        },
        getIdToken
      );
      setVerdictHistory((prev) => [verdict, ...prev]);
      setNotice({
        id: `ver-ok-${Date.now()}`,
        tone: verdict.valid ? "success" : "warning",
        title: `Verification Verdict: ${verdict.validity_status}`,
        message: verdict.reason,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `ver-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setBusy(false);
    }
  }

  const assignmentColumns: DataColumn<CentreExamAssignmentItem>[] = [
    { key: "exam", header: "Exam", className: "font-mono", render: (e) => e.exam_id },
    { key: "title", header: "Title", render: (e) => `${e.title} (${e.subject_code})` },
    {
      key: "status",
      header: "Lifecycle",
      render: (e) => <StatusBadge label={e.exam_status} tone={examStatusTone(e.exam_status)} />,
    },
    {
      key: "release",
      header: "Release & Window",
      render: (e) => (
        <div className="flex flex-wrap gap-1.5">
          <StatusBadge
            label={e.paper_released ? "Released" : "Held"}
            tone={e.paper_released ? "success" : "warning"}
          />
          <StatusBadge
            label={e.window_open ? "Window Open" : "Window Closed"}
            tone={e.window_open ? "info" : "neutral"}
          />
        </div>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      render: (e) => (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              setExamId(e.exam_id);
              if (e.paper_id) setPaperId(e.paper_id);
            }}
            className="text-xs font-medium text-vault-neon hover:text-emerald-300"
          >
            Select
          </button>
          {e.paper_id && (
            <button
              type="button"
              disabled={busy || !e.paper_released || !e.window_open}
              onClick={() => void handleDownloadPaper(e.paper_id as string)}
              className="text-xs font-medium text-vault-neon hover:underline disabled:text-slate-500 disabled:no-underline"
            >
              Download Paper
            </button>
          )}
        </div>
      ),
    },
  ];

  const verdictColumns: DataColumn<CentreReleaseVerdictResponse>[] = [
    { key: "ts", header: "Verified At (UTC)", className: "font-mono", render: (v) => v.verified_at_utc },
    { key: "bundle", header: "Bundle ID", className: "font-mono", render: (v) => v.bundle_id },
    { key: "centre", header: "Centre", className: "font-mono", render: (v) => v.centre_id },
    {
      key: "status",
      header: "Validity",
      render: (v) => (
        <StatusBadge label={v.validity_status} tone={v.valid ? "success" : "danger"} />
      ),
    },
    { key: "reason", header: "Reason", render: (v) => v.reason },
  ];

  const latestVerdict = verdictHistory[0] ?? null;

  return (
    <AppShell title="Examination Centre Release & Offline Verification">
      <div className="space-y-6">
        {notice && <NotificationBanner item={notice} onDismiss={() => setNotice(null)} />}

        <div className="grid gap-4 lg:grid-cols-4">
          <div className="cv-card p-5 lg:col-span-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-vault-neon">
                Examination Centre Terminal · Quorum &amp; Ed25519 Release
              </span>
              <StatusBadge
                label={boundCentreId ? "Centre Claim Bound" : "Scoped Inspection"}
                tone={boundCentreId ? "success" : "warning"}
              />
            </div>
            <p className="mt-2 text-xs text-vault-muted">
              Retrieve watermarked, answer-key-stripped student papers once 3-of-5 trustee quorum completes and verify offline release bundles within the {ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}-byte signed window.
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <DashboardCard
                title="Centre Profile"
                value={boundCentreId ?? effectiveCentreId}
                subtitle={`Pool: ${ECOSYSTEM_CONSTRAINTS.EXAMINATION_CENTRES} centres · UID: ${user?.uid ?? "—"}`}
                badge={{
                  label: boundCentreId ? "Claim Bound" : "Claim Unbound",
                  tone: boundCentreId ? "success" : "warning",
                }}
                icon={<Building2 className="h-4 w-4" />}
              />
              <DashboardCard
                title="Assigned Exams"
                value={assignedExams.length}
                subtitle={`${assignedExams.filter((e) => e.paper_released && e.window_open).length} open for download`}
                badge={{
                  label: loadingDashboard ? "Syncing" : "Schedule Tracked",
                  tone: loadingDashboard ? "info" : "neutral",
                }}
                icon={<FileCheck2 className="h-4 w-4" />}
              />
              <DashboardCard
                title="Offline Authorization"
                value={latestVerdict ? latestVerdict.validity_status.toUpperCase() : "UNVERIFIED"}
                subtitle={`Max ${ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}-byte signed payload`}
                badge={{
                  label: latestVerdict?.valid ? "Authorized" : "Locked",
                  tone: latestVerdict?.valid ? "success" : "neutral",
                }}
                icon={<KeyRound className="h-4 w-4" />}
              />
              <DashboardCard
                title="Delivery Status"
                value={downloadedPaper ? "DELIVERED" : latestVerdict?.valid ? "READY FOR EXAM" : "HELD"}
                subtitle={
                  downloadedPaper
                    ? `${downloadedPaper.question_count} Qs retrieved (answer keys excluded)`
                    : "Requires quorum release & active schedule"
                }
                badge={{ label: "Centre-Scoped", tone: downloadedPaper ? "success" : "info" }}
                icon={<ShieldCheck className="h-4 w-4" />}
              />
            </div>
          </div>

          <VaultTelemetryRing
            label="Offline Byte Envelope"
            valueText={
              decodedPayloadBytes === null
                ? "INVALID"
                : `${decodedPayloadBytes}/${ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}B`
            }
            subtitle={
              latestVerdict
                ? `Latest verdict: ${latestVerdict.validity_status}`
                : "Ed25519 + replay-nonce envelope"
            }
            percentage={
              decodedPayloadBytes === null
                ? 100
                : Math.min(100, (decodedPayloadBytes / ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES) * 100)
            }
            tone={
              decodedPayloadBytes === null ||
              decodedPayloadBytes > ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES
                ? "danger"
                : latestVerdict?.valid
                ? "neon"
                : "warning"
            }
          />
        </div>

        {/* Assigned Examinations & Schedules */}
        <section className="cv-card space-y-3 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">Assigned Examinations &amp; Paper Availability</h2>
              <p className="mt-0.5 text-xs text-vault-muted">
                Papers become downloadable only after 3-of-5 trustee quorum release and inside the active schedule window.
              </p>
            </div>
            <button
              type="button"
              disabled={loadingDashboard}
              onClick={() => void loadCentreDashboard()}
              className="cv-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDashboard ? "animate-spin" : ""}`} />
              {loadingDashboard ? "Refreshing..." : "Refresh Schedule"}
            </button>
          </div>
          {loadingDashboard && assignedExams.length === 0 ? (
            <LoadingState message="Loading centre exam schedule..." />
          ) : (
            <DataTable
              columns={assignmentColumns}
              rows={assignedExams}
              rowKey={(e) => e.exam_id}
              emptyTitle="No scheduled examinations assigned to this centre"
              emptyDescription="Assignments created by the Controller via /api/v1/admin/exams will appear here."
            />
          )}
        </section>

        {notifications.length > 0 && (
          <section className="cv-card space-y-2 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <Bell className="h-4 w-4 text-vault-neon" />
              <span>Centre Status Notifications</span>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {notifications.map((n, idx) => (
                <div
                  key={`${n.title}-${idx}`}
                  className="rounded-lg border border-vault-border bg-vault-bg/80 px-3 py-2 text-xs"
                >
                  <p className="font-medium text-white">{n.title}</p>
                  <p className="text-vault-muted">{n.message}</p>
                </div>
              ))}
            </div>
          </section>
        )}

        {downloadedPaper && (
          <section className="space-y-3 rounded-2xl border border-vault-neon/40 bg-vault-deep/20 p-5 shadow-neon-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Delivered Student Paper — {downloadedPaper.paper_id} ({downloadedPaper.centre_id})
                </h2>
                <p className="text-xs text-slate-300">
                  SHA-256: <span className="font-mono text-vault-neon">{downloadedPaper.paper_sha256.slice(0, 20)}...</span>{" "}
                  · Answer Keys Included: <strong>false</strong>
                </p>
              </div>
              <StatusBadge label={`${downloadedPaper.question_count} Questions`} tone="success" />
            </div>
            <div className="grid gap-2 md:grid-cols-2">
              {downloadedPaper.questions.slice(0, 6).map((q) => (
                <div key={q.question_id} className="rounded-lg border border-vault-border bg-vault-bg/80 p-3 text-xs">
                  <p className="font-mono text-vault-neon">
                    #{q.question_number} · {q.question_id} · {q.topic}
                  </p>
                  <p className="mt-1 text-white">{q.question}</p>
                </div>
              ))}
            </div>
          </section>
        )}

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="cv-card p-5">
            <h2 className="text-sm font-semibold text-white">Secure Centre Bundle Manifest &amp; Download</h2>
            <p className="mt-1 text-xs text-vault-muted">
              Requests centre-bound bundle metadata via <code className="font-mono text-vault-neon">POST /api/v1/offline/bundle</code> or
              downloads the watermarked student paper via <code className="font-mono text-vault-neon">GET /api/v1/offline/papers/{"{id}"}/download</code>.
            </p>
            <form onSubmit={(e) => void handleRequestBundle(e)} className="mt-4 space-y-3">
              <div>
                <label htmlFor="c-id" className="block text-xs font-medium text-slate-300">
                  Centre ID {isCentreRole && boundCentreId ? "(Locked to Verified Token Claim)" : ""}
                </label>
                <input
                  id="c-id"
                  type="text"
                  required
                  readOnly={Boolean(isCentreRole && boundCentreId)}
                  value={effectiveCentreId}
                  onChange={(e) => setCentreId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none read-only:opacity-75"
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="c-exam" className="block text-xs font-medium text-slate-300">
                    Exam ID
                  </label>
                  <input
                    id="c-exam"
                    type="text"
                    required
                    value={examId}
                    onChange={(e) => setExamId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="c-paper" className="block text-xs font-medium text-slate-300">
                    Paper ID
                  </label>
                  <input
                    id="c-paper"
                    type="text"
                    required
                    value={paperId}
                    onChange={(e) => setPaperId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="submit"
                  disabled={busy}
                  className="cv-btn-primary px-4 py-2 text-xs disabled:opacity-50"
                >
                  Request Secure Bundle Manifest
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDownloadPaper(paperId)}
                  className="cv-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download Released Paper
                </button>
              </div>
            </form>

            {bundleManifest && (
              <div className="mt-4 space-y-1 rounded-lg border border-vault-border bg-vault-bg/80 p-3 text-xs text-slate-300">
                <p>
                  Window: <span className="font-mono text-vault-neon">{bundleManifest.valid_from_utc}</span> →{" "}
                  <span className="font-mono text-vault-neon">{bundleManifest.valid_until_utc}</span>
                </p>
                <p>
                  Payload Bytes: {bundleManifest.payload_byte_length}/
                  {ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}
                </p>
              </div>
            )}
          </section>

          <section className="cv-card p-5">
            <h2 className="text-sm font-semibold text-white">Offline Payload Verification</h2>
            <p className="mt-1 text-xs text-vault-muted">
              Validates signed authorization payload (&le;{" "}
              {ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES} bytes) via{" "}
              <code className="font-mono text-vault-neon">POST /api/v1/offline/verify</code>.
            </p>
            <form onSubmit={(e) => void handleVerifyRelease(e)} className="mt-4 space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="v-bundle" className="block text-xs font-medium text-slate-300">
                    Bundle ID
                  </label>
                  <input
                    id="v-bundle"
                    type="text"
                    required
                    value={bundleId}
                    onChange={(e) => setBundleId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="v-nonce" className="block text-xs font-medium text-slate-300">
                    Challenge Nonce (min 8 chars)
                  </label>
                  <input
                    id="v-nonce"
                    type="text"
                    required
                    minLength={8}
                    value={challengeNonce}
                    onChange={(e) => setChallengeNonce(e.target.value)}
                    placeholder="nonce-2026-01"
                    className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 text-xs text-white focus:border-vault-neon focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <label htmlFor="v-payload" className="block text-xs font-medium text-slate-300">
                    Signed Payload (Base64, max 200 decoded bytes)
                  </label>
                  <span
                    className={`font-mono text-[11px] ${
                      decodedPayloadBytes === null ||
                      decodedPayloadBytes > ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES
                        ? "text-rose-400"
                        : "text-vault-neon"
                    }`}
                  >
                    {decodedPayloadBytes === null
                      ? "Invalid base64"
                      : `${decodedPayloadBytes}/${ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES} bytes`}
                  </span>
                </div>
                <textarea
                  id="v-payload"
                  rows={2}
                  required
                  value={signedPayloadB64}
                  onChange={(e) => setSignedPayloadB64(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 font-mono text-xs text-white focus:border-vault-neon focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="v-sig" className="block text-xs font-medium text-slate-300">
                  Signature (Base64)
                </label>
                <input
                  id="v-sig"
                  type="text"
                  required
                  value={signatureB64}
                  onChange={(e) => setSignatureB64(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-vault-border bg-vault-bg px-3 py-2 font-mono text-xs text-white focus:border-vault-neon focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="cv-btn-primary px-4 py-2 text-xs disabled:opacity-50"
              >
                Verify Offline Authorization
              </button>
            </form>
          </section>
        </div>

        <DataTable
          columns={verdictColumns}
          rows={verdictHistory}
          rowKey={(v) => `${v.verified_at_utc}-${v.bundle_id}`}
          emptyTitle="No offline verifications recorded"
          emptyDescription="Verification verdicts returned by /api/v1/offline/verify will appear here."
        />
      </div>
    </AppShell>
  );
}