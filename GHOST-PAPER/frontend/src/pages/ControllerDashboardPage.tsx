import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  Building2,
  FileSpreadsheet,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Users,
} from "lucide-react";
import { AppShell } from "../components/AppShell";
import { AuditLogTable } from "../components/AuditLogTable";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DashboardCard } from "../components/DashboardCard";
import { DataTable, type DataColumn } from "../components/DataTable";
import { SearchFilterBar } from "../components/SearchFilterBar";
import {
  CryptographicPipelineVisual,
  DualBossAuthMatrix,
} from "../components/SecurityVisualizations";
import {
  ErrorState,
  LoadingState,
  NotificationBanner,
  type NotificationItem,
} from "../components/StateNotice";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { adminApi } from "../services/adminApi";
import { aiLeakApi } from "../services/aiLeakApi";
import { formatApiError } from "../services/apiClient";
import { paperEngineApi } from "../services/paperEngineApi";
import {
  ECOSYSTEM_CONSTRAINTS,
  type ApiKeyMetadataResponse,
  type ArchiveSetMetadata,
  type AuditLogEntry,
  type ExamCreateRequest,
  type ExamLifecycleStatus,
  type ExamStatusResponse,
  type HealthResponse,
  type PaperLeakageAnalysisResponse,
  type RegistrationApprovalItem,
  type SecurityStatusMap,
  type UserProfileResponse,
  type UserRoleAssignRequest,
} from "../types/api";
import { ROLE_LABELS, USER_ROLES, type UserRole } from "../types/roles";

type ControllerTab = "overview" | "security" | "exams" | "audit";

function toUtcIsoString(localOrIso: string): string {
  const trimmed = localOrIso.trim();
  if (!trimmed) return trimmed;
  if (trimmed.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(trimmed)) {
    return trimmed;
  }
  const parsed = new Date(trimmed);
  return Number.isNaN(parsed.getTime()) ? `${trimmed}:00Z` : parsed.toISOString();
}

export function ControllerDashboardPage() {
  const { user, getIdToken } = useAuth();
  const [activeTab, setActiveTab] = useState<ControllerTab>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [notice, setNotice] = useState<NotificationItem | null>(null);

  const [securityStatus, setSecurityStatus] = useState<SecurityStatusMap | null>(null);
  const [loadingSecurity, setLoadingSecurity] = useState(false);
  const [securityError, setSecurityError] = useState<string | null>(null);

  // User & role management state
  const [roleForm, setRoleForm] = useState<UserRoleAssignRequest>({
    uid: "",
    role: USER_ROLES.QUESTION_SETTER,
    centre_id: "",
  });
  const [confirmRoleOpen, setConfirmRoleOpen] = useState(false);
  const [assigningRole, setAssigningRole] = useState(false);
  const [provisionedUsers, setProvisionedUsers] = useState<UserProfileResponse[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [apiKeys, setApiKeys] = useState<ApiKeyMetadataResponse[]>([]);
  const [rotatedSecret, setRotatedSecret] = useState<string | null>(null);
  const [loadingKeys, setLoadingKeys] = useState(false);
  const [registrations, setRegistrations] = useState<RegistrationApprovalItem[]>([]);
  const [regAdminCode, setRegAdminCode] = useState("");
  const [regRejectReason, setRegRejectReason] = useState("");
  const [decidingRegId, setDecidingRegId] = useState<string | null>(null);
  const [archiveSets, setArchiveSets] = useState<ArchiveSetMetadata[]>([]);
  const [paperAnalyses, setPaperAnalyses] = useState<PaperLeakageAnalysisResponse[]>([]);

  // Examination creation & management state
  const [examForm, setExamForm] = useState<ExamCreateRequest>({
    exam_id: "",
    title: "",
    subject_code: "",
    scheduled_start_utc: "",
    scheduled_end_utc: "",
    required_trustee_quorum: ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM,
    paper_id: "",
  });
  const [examCentresText, setExamCentresText] = useState("CENTRE-001");
  const [assignExamId, setAssignExamId] = useState("");
  const [assignPaperId, setAssignPaperId] = useState("");
  const [assignCentresText, setAssignCentresText] = useState("CENTRE-001, CENTRE-002");
  const [creatingExam, setCreatingExam] = useState(false);
  const [updatingExam, setUpdatingExam] = useState(false);
  const [loadingExams, setLoadingExams] = useState(false);
  const [exams, setExams] = useState<ExamStatusResponse[]>([]);
  const [examSearch, setExamSearch] = useState("");

  // Audit log state
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [auditSearch, setAuditSearch] = useState("");
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState("all");

  const loadUsersAndKeys = useCallback(async () => {
    setLoadingUsers(true);
    setLoadingKeys(true);
    setLoadingSecurity(true);
    setSecurityError(null);
    try {
      const [usersResult, keysResult, regsResult, setsResult, analysesResult, secResult] =
        await Promise.allSettled([
          adminApi.listUsers(getIdToken),
          adminApi.listApiKeys(getIdToken),
          adminApi.listRegistrations(getIdToken),
          paperEngineApi.listArchiveSets(getIdToken),
          aiLeakApi.listPaperAnalyses(getIdToken),
          adminApi.getSecurityStatus(getIdToken),
        ]);
      if (usersResult.status === "fulfilled" && Array.isArray(usersResult.value)) {
        setProvisionedUsers(usersResult.value);
      }
      if (keysResult.status === "fulfilled" && Array.isArray(keysResult.value)) {
        setApiKeys(keysResult.value);
      }
      if (regsResult.status === "fulfilled" && Array.isArray(regsResult.value)) {
        setRegistrations(regsResult.value);
      }
      if (setsResult.status === "fulfilled" && Array.isArray(setsResult.value?.sets)) {
        setArchiveSets(setsResult.value.sets);
      }
      if (analysesResult.status === "fulfilled" && Array.isArray(analysesResult.value)) {
        setPaperAnalyses(analysesResult.value);
      }
      if (secResult.status === "fulfilled" && secResult.value) {
        setSecurityStatus(secResult.value);
      }
    } finally {
      setLoadingUsers(false);
      setLoadingKeys(false);
      setLoadingSecurity(false);
    }
  }, [getIdToken]);

  async function handleRegistrationDecision(requestId: string, approved: boolean) {
    setNotice(null);
    if (!approved && regRejectReason.trim().length < 3) {
      setNotice({
        id: `reg-val-${Date.now()}`,
        tone: "error",
        title: "Rejection Reason Required",
        message: "Provide at least 3 characters in Rejection Reason before rejecting.",
      });
      return;
    }
    setDecidingRegId(requestId);
    try {
      const updated = await adminApi.decideRegistration(
        requestId,
        {
          approved,
          reason: approved ? "Approved by Super Admin" : regRejectReason.trim(),
          admin_code: regAdminCode.trim() || null,
        },
        getIdToken
      );
      setRegistrations((prev) => prev.map((r) => (r.request_id === requestId ? updated : r)));
      await loadUsersAndKeys();
      setNotice({
        id: `reg-dec-${Date.now()}`,
        tone:
          updated.status === "approved"
            ? "success"
            : updated.status === "rejected"
            ? "warning"
            : "info",
        title: `Registration ${updated.status.toUpperCase()}`,
        message: updated.notification_message,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `reg-dec-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setDecidingRegId(null);
    }
  }

  useEffect(() => {
    setHealthLoading(true);
    adminApi
      .getHealth()
      .then(setHealth)
      .catch(() => setHealth(null))
      .finally(() => setHealthLoading(false));
    void loadUsersAndKeys();
  }, [loadUsersAndKeys]);

  async function handleRotateKey(scope: ApiKeyMetadataResponse["scope"]) {
    setLoadingKeys(true);
    setNotice(null);
    try {
      const res = await adminApi.rotateApiKey(scope, getIdToken);
      setRotatedSecret(res.api_key);
      await loadUsersAndKeys();
      setNotice({
        id: `key-rot-${Date.now()}`,
        tone: "success",
        title: `Rotated ${scope} API Key`,
        message: "Copy the newly issued stage key now; raw secrets are shown once.",
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `key-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingKeys(false);
    }
  }

  async function handleRevokeKey(keyId: string) {
    setLoadingKeys(true);
    setNotice(null);
    try {
      await adminApi.revokeApiKey(keyId, getIdToken);
      await loadUsersAndKeys();
      setNotice({
        id: `key-rev-${Date.now()}`,
        tone: "info",
        title: "API Key Revoked",
        message: `Key ${keyId} revoked on backend.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `key-rev-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingKeys(false);
    }
  }

  async function handleConfirmRoleAssign() {
    setAssigningRole(true);
    setNotice(null);
    try {
      const payload: UserRoleAssignRequest = {
        uid: roleForm.uid.trim(),
        role: roleForm.role,
        centre_id:
          roleForm.role === USER_ROLES.EXAMINATION_CENTRE && roleForm.centre_id?.trim()
            ? roleForm.centre_id.trim()
            : null,
      };
      const created = await adminApi.assignUserRole(payload, getIdToken);
      setProvisionedUsers((prev) => [created, ...prev]);
      setNotice({
        id: `role-${Date.now()}`,
        tone: "success",
        title: "Role Assigned",
        message: `Assigned ${ROLE_LABELS[created.role]} to ${created.uid}.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `role-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setAssigningRole(false);
      setConfirmRoleOpen(false);
    }
  }

  const loadExams = useCallback(async () => {
    setLoadingExams(true);
    try {
      const list = await adminApi.listExams(getIdToken);
      setExams(list);
      if (list.length > 0 && !assignExamId) {
        setAssignExamId(list[0].exam_id);
        if (list[0].paper_id) setAssignPaperId(list[0].paper_id);
      }
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `exam-list-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingExams(false);
    }
  }, [getIdToken, assignExamId]);

  useEffect(() => {
    if (activeTab === "exams") {
      void loadExams();
    }
  }, [activeTab, loadExams]);

  async function handleCreateExam(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreatingExam(true);
    setNotice(null);
    try {
      const centres = examCentresText
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      const created = await adminApi.createExam(
        {
          ...examForm,
          scheduled_start_utc: toUtcIsoString(examForm.scheduled_start_utc),
          scheduled_end_utc: toUtcIsoString(examForm.scheduled_end_utc),
          paper_id: examForm.paper_id?.trim() || null,
          assigned_centre_ids: centres,
        },
        getIdToken
      );
      setExams((prev) => [created, ...prev.filter((e) => e.exam_id !== created.exam_id)]);
      setAssignExamId(created.exam_id);
      if (created.paper_id) setAssignPaperId(created.paper_id);
      setNotice({
        id: `exam-${Date.now()}`,
        tone: "success",
        title: "Examination Created",
        message: `Examination ${created.exam_id} scheduled (${created.status}).`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `exam-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setCreatingExam(false);
    }
  }

  async function handleAssignCentres(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setUpdatingExam(true);
    setNotice(null);
    try {
      const centres = assignCentresText
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      const updated = await adminApi.assignExamCentres(
        assignExamId.trim(),
        { paper_id: assignPaperId.trim(), centre_ids: centres },
        getIdToken
      );
      setExams((prev) => prev.map((e) => (e.exam_id === updated.exam_id ? updated : e)));
      setNotice({
        id: `assign-ok-${Date.now()}`,
        tone: "success",
        title: "Examination Centres Assigned",
        message: `Assigned paper ${updated.paper_id} to ${centres.length} centre(s) for ${updated.exam_id}.`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `assign-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setUpdatingExam(false);
    }
  }

  async function handleStatusTransition(targetExamId: string, nextStatus: ExamLifecycleStatus) {
    setUpdatingExam(true);
    setNotice(null);
    try {
      const updated = await adminApi.updateExamStatus(
        targetExamId,
        { status: nextStatus },
        getIdToken
      );
      setExams((prev) => prev.map((e) => (e.exam_id === updated.exam_id ? updated : e)));
      setNotice({
        id: `st-ok-${Date.now()}`,
        tone: "success",
        title: "Examination Status Updated",
        message: `${updated.exam_id} transitioned to "${updated.status}".`,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `st-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setUpdatingExam(false);
    }
  }

  async function handleFetchAuditLogs() {
    setLoadingLogs(true);
    setNotice(null);
    try {
      const logs = await adminApi.listAuditLogs(getIdToken);
      setAuditLogs(logs);
    } catch (err) {
      const formatted = formatApiError(err);
      setNotice({
        id: `audit-err-${Date.now()}`,
        tone: formatted.variant,
        title: formatted.title,
        message: formatted.message,
      });
    } finally {
      setLoadingLogs(false);
    }
  }

  const filteredExams = useMemo(() => {
    const q = examSearch.trim().toLowerCase();
    if (!q) return exams;
    return exams.filter(
      (ex) =>
        ex.exam_id.toLowerCase().includes(q) ||
        ex.title.toLowerCase().includes(q) ||
        ex.subject_code.toLowerCase().includes(q)
    );
  }, [exams, examSearch]);

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      const matchesSearch =
        !q ||
        entry.actor_uid.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        entry.resource_id.toLowerCase().includes(q);
      const matchesOutcome =
        auditOutcomeFilter === "all" ||
        entry.outcome.toLowerCase() === auditOutcomeFilter.toLowerCase();
      return matchesSearch && matchesOutcome;
    });
  }, [auditLogs, auditSearch, auditOutcomeFilter]);

  const examColumns: DataColumn<ExamStatusResponse>[] = [
    { key: "id", header: "Exam ID", className: "font-mono", render: (r) => r.exam_id },
    { key: "title", header: "Title", render: (r) => `${r.title} (${r.subject_code})` },
    {
      key: "paper",
      header: "Paper / Centres",
      render: (r) => (
        <span className="text-xs text-[#A0A0A0]">
          {r.paper_id ?? "Unlinked"} · {(r.assigned_centre_ids ?? []).length} centres
        </span>
      ),
    },
    {
      key: "quorum",
      header: "Quorum",
      render: (r) => `${r.required_trustee_quorum} / ${ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES}`,
    },
    {
      key: "status",
      header: "Status",
      render: (r) => (
        <StatusBadge
          label={r.status}
          tone={
            r.status === "cancelled"
              ? "danger"
              : r.status === "active" || r.status === "ready"
              ? "success"
              : r.status === "completed"
              ? "neutral"
              : "info"
          }
        />
      ),
    },
    {
      key: "lifecycle",
      header: "Update Lifecycle",
      render: (r) => (
        <select
          aria-label={`Lifecycle status for ${r.exam_id}`}
          value={r.status}
          disabled={updatingExam || r.status === "completed" || r.status === "cancelled"}
          onChange={(e) =>
            void handleStatusTransition(r.exam_id, e.target.value as ExamLifecycleStatus)
          }
          className="rounded-lg border border-[#22332A] bg-[#050505] px-2 py-1 text-[11px] text-white disabled:opacity-50"
        >
          <option value="scheduled">scheduled</option>
          <option value="ready">ready</option>
          <option value="active">active</option>
          <option value="completed">completed</option>
          <option value="cancelled">cancelled</option>
        </select>
      ),
    },
  ];

  const userColumns: DataColumn<UserProfileResponse>[] = [
    { key: "uid", header: "UID", className: "font-mono text-[#00F56A]", render: (u) => u.uid },
    { key: "email", header: "Email", render: (u) => u.email },
    {
      key: "role",
      header: "Role",
      render: (u) => <StatusBadge label={ROLE_LABELS[u.role]} tone="info" />,
    },
    { key: "centre", header: "Centre ID", render: (u) => u.centre_id ?? "—" },
  ];

  const inputCls =
    "mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs text-white focus:border-[#00F56A] focus:outline-none";

  return (
    <AppShell title="Super Admin / Controller Workspace">
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#22332A] pb-4">
          <div className="flex flex-wrap gap-2" role="tablist" aria-label="Controller sections">
            {(
              [
                ["overview", "System & User Management"],
                ["security", "Security & Dual-Boss Monitor"],
                ["exams", "Examination Management"],
                ["audit", "Audit Logs"],
              ] as const
            ).map(([tabKey, label]) => (
              <button
                key={tabKey}
                type="button"
                role="tab"
                aria-selected={activeTab === tabKey}
                onClick={() => setActiveTab(tabKey)}
                className={`rounded-xl px-3.5 py-2 text-xs font-semibold transition-all ${
                  activeTab === tabKey
                    ? "bg-[#00F56A] text-[#050505] shadow-neon-sm"
                    : "border border-[#22332A] bg-[#151515] text-[#A0A0A0] hover:border-[#00F56A]/45 hover:text-white"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {user?.adminSlot && (
              <StatusBadge label={`Super Admin Slot #${user.adminSlot}`} tone="success" />
            )}
            <StatusBadge label="Backend Authority Enforced" tone="info" />
          </div>
        </div>

        {notice && <NotificationBanner item={notice} onDismiss={() => setNotice(null)} />}

        {activeTab === "overview" && (
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <DashboardCard
                title="System Status"
                value={health ? health.status.toUpperCase() : "OFFLINE"}
                subtitle={
                  healthLoading
                    ? "Probing /api/v1/health..."
                    : health
                    ? `${health.service} (${health.environment})`
                    : "Start FastAPI to verify live health"
                }
                badge={{
                  label: health?.firebase_initialized ? "Firebase Ready" : "Firebase Placeholder",
                  tone: health?.firebase_initialized ? "success" : "warning",
                }}
                icon={<Activity className="h-4 w-4" />}
              />
              <DashboardCard
                title="Question Bank Target"
                value={`${ECOSYSTEM_CONSTRAINTS.QUESTION_BANK_SIZE.toLocaleString()} Qs`}
                subtitle={`${ECOSYSTEM_CONSTRAINTS.SETTERS_COUNT} setters × ${ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_SETTER_POOL} Qs · ${ECOSYSTEM_CONSTRAINTS.TOPICS_COUNT} topics`}
                badge={{ label: "Policy Baseline", tone: "neutral" }}
                icon={<Users className="h-4 w-4" />}
              />
              <DashboardCard
                title="Trustee Quorum"
                value={`${ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM} of ${ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES}`}
                subtitle="Minimum distinct trustee approvals required"
                badge={{ label: "Backend Enforced", tone: "info" }}
                icon={<KeyRound className="h-4 w-4" />}
              />
              <DashboardCard
                title="Examination Centres"
                value={ECOSYSTEM_CONSTRAINTS.EXAMINATION_CENTRES}
                subtitle={`Max ${ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}B signed offline token`}
                badge={{ label: "Centre Scope", tone: "neutral" }}
                icon={<Building2 className="h-4 w-4" />}
              />
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              <section className="cv-card p-5">
                <div className="flex items-center gap-2 text-[#00F56A]">
                  <ShieldCheck className="h-4 w-4" />
                  <h2 className="text-sm font-semibold text-white">
                    User &amp; Role Provisioning
                  </h2>
                </div>
                <p className="mt-1 text-xs text-[#A0A0A0]">
                  Assigns Firebase custom role claims via{" "}
                  <code>POST /api/v1/admin/users/role</code>. Users cannot change their own role.
                </p>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    setConfirmRoleOpen(true);
                  }}
                  className="mt-4 space-y-3"
                >
                  <div>
                    <label htmlFor="admin-uid" className="block text-xs font-medium text-[#A0A0A0]">
                      Firebase User UID
                    </label>
                    <input
                      id="admin-uid"
                      type="text"
                      required
                      value={roleForm.uid}
                      onChange={(e) => setRoleForm({ ...roleForm, uid: e.target.value })}
                      placeholder="uid_from_firebase_auth"
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label htmlFor="admin-role" className="block text-xs font-medium text-[#A0A0A0]">
                      Target Ecosystem Role
                    </label>
                    <select
                      id="admin-role"
                      value={roleForm.role}
                      onChange={(e) =>
                        setRoleForm({ ...roleForm, role: e.target.value as UserRole })
                      }
                      className={inputCls}
                    >
                      {Object.values(USER_ROLES).map((role) => (
                        <option key={role} value={role}>
                          {ROLE_LABELS[role]} ({role})
                        </option>
                      ))}
                    </select>
                  </div>
                  {roleForm.role === USER_ROLES.EXAMINATION_CENTRE && (
                    <div>
                      <label
                        htmlFor="admin-centre-id"
                        className="block text-xs font-medium text-[#A0A0A0]"
                      >
                        Bound Centre ID
                      </label>
                      <input
                        id="admin-centre-id"
                        type="text"
                        required
                        value={roleForm.centre_id ?? ""}
                        onChange={(e) => setRoleForm({ ...roleForm, centre_id: e.target.value })}
                        placeholder="CENTRE-001"
                        className={inputCls}
                      />
                    </div>
                  )}
                  <button type="submit" className="cv-btn-primary">
                    Provision Role Claim
                  </button>
                </form>
              </section>

              <section className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-white">
                    Registered &amp; Provisioned Users
                  </h2>
                  <button
                    type="button"
                    onClick={() => void loadUsersAndKeys()}
                    disabled={loadingUsers}
                    className="cv-btn-secondary px-3 py-1.5"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    {loadingUsers ? "Loading..." : "Refresh Users"}
                  </button>
                </div>
                <DataTable
                  columns={userColumns}
                  rows={provisionedUsers}
                  rowKey={(u) => u.uid}
                  emptyTitle="No user accounts loaded yet"
                  emptyDescription="Users registered in backend/Firebase or provisioned by Super Admin appear here."
                />
              </section>
            </div>

            <section className="cv-card space-y-3 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Member 3 Stage API Keys (Firewall &amp; Split Storage)
                  </h2>
                  <p className="text-xs text-[#A0A0A0]">
                    Managed exclusively via <code>/api/v1/admin/api-keys</code>. Server hashes raw
                    secrets with SHA-256.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(["dual_boss", "split_store", "combine", "verify"] as const).map((scope) => (
                    <button
                      key={scope}
                      type="button"
                      disabled={loadingKeys}
                      onClick={() => void handleRotateKey(scope)}
                      className="rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/40 px-2.5 py-1.5 font-mono text-[11px] font-medium text-[#00F56A] hover:bg-[#123D2B] disabled:opacity-50"
                    >
                      Rotate {scope}
                    </button>
                  ))}
                </div>
              </div>
              {rotatedSecret && (
                <div className="rounded-xl border border-amber-400/45 bg-amber-950/35 p-3 text-xs text-amber-200">
                  <strong>One-time Stage API Key:</strong>{" "}
                  <code className="select-all text-white">{rotatedSecret}</code>
                </div>
              )}
              <DataTable
                columns={[
                  { key: "id", header: "Key ID", className: "font-mono", render: (k) => k.key_id },
                  {
                    key: "scope",
                    header: "Scope",
                    className: "font-mono text-[#00F56A]",
                    render: (k) => k.scope,
                  },
                  {
                    key: "prefix",
                    header: "Prefix",
                    className: "font-mono",
                    render: (k) => k.key_prefix,
                  },
                  {
                    key: "active",
                    header: "Status",
                    render: (k) => (
                      <StatusBadge
                        label={k.active ? "active" : "revoked"}
                        tone={k.active ? "success" : "danger"}
                      />
                    ),
                  },
                  {
                    key: "actions",
                    header: "Action",
                    render: (k) =>
                      k.active ? (
                        <button
                          type="button"
                          onClick={() => void handleRevokeKey(k.key_id)}
                          className="rounded-lg border border-rose-500/45 px-2.5 py-1 text-[11px] text-rose-300 hover:bg-rose-950/50"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-[11px] text-[#A0A0A0]">—</span>
                      ),
                  },
                ]}
                rows={apiKeys}
                rowKey={(k) => k.key_id}
                emptyTitle="No active stage API keys configured"
                emptyDescription="Configure stage keys via environment or rotate a key above."
              />
            </section>

            <section className="cv-card space-y-4 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Dual Super Admin Registration Approvals (2-of-2 Required)
                  </h2>
                  <p className="text-xs text-[#A0A0A0]">
                    Both independent Super Administrators must approve pending user accounts before
                    activation. Rejection blocks access.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <input
                    aria-label="Super Admin Approval Code"
                    type="password"
                    value={regAdminCode}
                    onChange={(e) => setRegAdminCode(e.target.value)}
                    placeholder="Optional Admin Code"
                    className="rounded-xl border border-[#22332A] bg-[#050505] px-2.5 py-1.5 font-mono text-xs text-white focus:border-[#00F56A] focus:outline-none"
                  />
                  <input
                    aria-label="Registration Rejection Reason"
                    type="text"
                    value={regRejectReason}
                    onChange={(e) => setRegRejectReason(e.target.value)}
                    placeholder="Rejection reason (if rejecting)"
                    className="rounded-xl border border-[#22332A] bg-[#050505] px-2.5 py-1.5 text-xs text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
              </div>
              <DataTable
                columns={[
                  {
                    key: "id",
                    header: "Request ID",
                    className: "font-mono text-[#00F56A]",
                    render: (r) => r.request_id,
                  },
                  {
                    key: "applicant",
                    header: "Applicant",
                    render: (r) => (
                      <div className="text-xs">
                        <div className="font-semibold text-white">{r.full_name}</div>
                        <div className="text-[11px] text-[#A0A0A0]">
                          {r.email} · {r.organization}
                        </div>
                      </div>
                    ),
                  },
                  {
                    key: "role",
                    header: "Requested Role",
                    render: (r) => <StatusBadge label={ROLE_LABELS[r.requested_role]} tone="info" />,
                  },
                  {
                    key: "progress",
                    header: "2-Admin Quorum",
                    render: (r) => (
                      <StatusBadge
                        label={`${r.status} (${r.approvals_count}/${r.required_approvals})`}
                        tone={
                          r.status === "approved"
                            ? "success"
                            : r.status === "rejected"
                            ? "danger"
                            : "warning"
                        }
                      />
                    ),
                  },
                  {
                    key: "decision",
                    header: "Decision",
                    render: (r) =>
                      r.status === "pending" ? (
                        <div className="flex gap-1.5">
                          <button
                            type="button"
                            disabled={decidingRegId === r.request_id}
                            onClick={() => void handleRegistrationDecision(r.request_id, true)}
                            className="rounded-lg border border-[#00F56A]/50 bg-[#123D2B]/60 px-2.5 py-1 text-[11px] font-semibold text-[#00F56A] hover:bg-[#123D2B] disabled:opacity-50"
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            disabled={decidingRegId === r.request_id}
                            onClick={() => void handleRegistrationDecision(r.request_id, false)}
                            className="rounded-lg border border-rose-500/45 bg-rose-950/35 px-2.5 py-1 text-[11px] text-rose-300 hover:bg-rose-950/60 disabled:opacity-50"
                          >
                            Reject
                          </button>
                        </div>
                      ) : (
                        <span className="text-[11px] text-[#A0A0A0]">{r.notification_message}</span>
                      ),
                  },
                ]}
                rows={registrations}
                rowKey={(r) => r.request_id}
                emptyTitle="No registration requests queued"
                emptyDescription="Pending accounts registered at /register will appear here for independent two-admin approval."
              />
            </section>

            <section className="grid gap-4 sm:grid-cols-2">
              <div className="cv-card cv-card-interactive p-5">
                <h2 className="text-sm font-semibold text-white">Paper Sets &amp; Encryption Vault</h2>
                <p className="mt-1 text-xs text-[#A0A0A0]">
                  Archive repository loaded:{" "}
                  <strong className="font-mono text-[#00F56A]">{archiveSets.length}</strong>{" "}
                  question paper sets. Dual-Boss firewall &amp; AES-256-GCM at-rest vault enabled.
                </p>
              </div>
              <div className="cv-card cv-card-interactive p-5">
                <h2 className="text-sm font-semibold text-white">Leakage Analysis Reports</h2>
                <p className="mt-1 text-xs text-[#A0A0A0]">
                  Persisted paper-vs-bank analyses:{" "}
                  <strong className="font-mono text-[#00F56A]">{paperAnalyses.length}</strong>.{" "}
                  {paperAnalyses[0]
                    ? `Latest (${paperAnalyses[0].paper_id}): ${paperAnalyses[0].overall_overlap_percentage}% overlap.`
                    : "Run full 90-question bank overlap analysis from Investigation Workspace."}
                </p>
              </div>
            </section>
          </div>
        )}

        {activeTab === "security" && (
          <div className="space-y-6">
            <CryptographicPipelineVisual
              securityStatus={securityStatus}
              apiOnline={Boolean(health)}
            />
            <DualBossAuthMatrix
              statuses={securityStatus}
              loading={loadingSecurity}
              error={securityError}
            />
          </div>
        )}

        {activeTab === "exams" && (
          <div className="space-y-6">
            <div className="grid gap-6 lg:grid-cols-2">
              <section className="cv-card p-5">
                <div className="flex items-center gap-2 text-[#00F56A]">
                  <FileSpreadsheet className="h-4 w-4" />
                  <h2 className="text-sm font-semibold text-white">Create Examination</h2>
                </div>
                <p className="mt-1 text-xs text-[#A0A0A0]">
                  Submits to <code>POST /api/v1/admin/exams</code>. Papers enforce{" "}
                  {ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER} questions (
                  {ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_TOPIC}/topic, max{" "}
                  {ECOSYSTEM_CONSTRAINTS.MAX_QUESTIONS_PER_SETTER_IN_PAPER}/setter,{" "}
                  {ECOSYSTEM_CONSTRAINTS.MARKS_PER_QUESTION} mark each).
                </p>

                <form onSubmit={(e) => void handleCreateExam(e)} className="mt-4 space-y-3">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="exam-id" className="block text-xs font-medium text-[#A0A0A0]">
                        Exam ID
                      </label>
                      <input
                        id="exam-id"
                        type="text"
                        required
                        value={examForm.exam_id}
                        onChange={(e) => setExamForm({ ...examForm, exam_id: e.target.value })}
                        placeholder="EXAM-2026-CS101"
                        className={inputCls}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="subject-code"
                        className="block text-xs font-medium text-[#A0A0A0]"
                      >
                        Subject Code
                      </label>
                      <input
                        id="subject-code"
                        type="text"
                        required
                        value={examForm.subject_code}
                        onChange={(e) =>
                          setExamForm({ ...examForm, subject_code: e.target.value })
                        }
                        placeholder="CS101"
                        className={inputCls}
                      />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="exam-title" className="block text-xs font-medium text-[#A0A0A0]">
                      Examination Title
                    </label>
                    <input
                      id="exam-title"
                      type="text"
                      required
                      value={examForm.title}
                      onChange={(e) => setExamForm({ ...examForm, title: e.target.value })}
                      placeholder="National Computer Science Assessment 2026"
                      className={inputCls}
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="exam-start" className="block text-xs font-medium text-[#A0A0A0]">
                        Start (UTC ISO)
                      </label>
                      <input
                        id="exam-start"
                        type="datetime-local"
                        required
                        value={examForm.scheduled_start_utc}
                        onChange={(e) =>
                          setExamForm({ ...examForm, scheduled_start_utc: e.target.value })
                        }
                        className={inputCls}
                      />
                    </div>
                    <div>
                      <label htmlFor="exam-end" className="block text-xs font-medium text-[#A0A0A0]">
                        End (UTC ISO)
                      </label>
                      <input
                        id="exam-end"
                        type="datetime-local"
                        required
                        value={examForm.scheduled_end_utc}
                        onChange={(e) =>
                          setExamForm({ ...examForm, scheduled_end_utc: e.target.value })
                        }
                        className={inputCls}
                      />
                    </div>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="exam-quorum" className="block text-xs font-medium text-[#A0A0A0]">
                        Required Trustee Quorum (3–5)
                      </label>
                      <input
                        id="exam-quorum"
                        type="number"
                        min={ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM}
                        max={ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES}
                        required
                        value={examForm.required_trustee_quorum}
                        onChange={(e) =>
                          setExamForm({
                            ...examForm,
                            required_trustee_quorum: Number(e.target.value),
                          })
                        }
                        className={inputCls}
                      />
                    </div>
                    <div>
                      <label htmlFor="exam-paper-id" className="block text-xs font-medium text-[#A0A0A0]">
                        Linked Paper ID (Optional)
                      </label>
                      <input
                        id="exam-paper-id"
                        type="text"
                        value={examForm.paper_id ?? ""}
                        onChange={(e) => setExamForm({ ...examForm, paper_id: e.target.value })}
                        placeholder="Set_23 or PAPER-..."
                        className={inputCls}
                      />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="exam-centres" className="block text-xs font-medium text-[#A0A0A0]">
                      Assigned Centre IDs (Comma-Separated)
                    </label>
                    <input
                      id="exam-centres"
                      type="text"
                      value={examCentresText}
                      onChange={(e) => setExamCentresText(e.target.value)}
                      placeholder="CENTRE-001, CENTRE-002"
                      className={inputCls}
                    />
                  </div>
                  <button type="submit" disabled={creatingExam} className="cv-btn-primary">
                    {creatingExam ? "Creating..." : "Create Examination"}
                  </button>
                </form>
              </section>

              <section className="cv-card space-y-5 p-5">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Assign Paper &amp; Examination Centres
                  </h2>
                  <p className="mt-1 text-xs text-[#A0A0A0]">
                    Links a validated paper ID and eligible centres via{" "}
                    <code>POST /api/v1/admin/exams/{"{exam_id}"}/assign</code>.
                  </p>
                  <form onSubmit={(e) => void handleAssignCentres(e)} className="mt-3 space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label
                          htmlFor="assign-exam-id"
                          className="block text-xs font-medium text-[#A0A0A0]"
                        >
                          Exam ID
                        </label>
                        <input
                          id="assign-exam-id"
                          type="text"
                          required
                          value={assignExamId}
                          onChange={(e) => setAssignExamId(e.target.value)}
                          placeholder="EXAM-2026-CS101"
                          className={inputCls}
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="assign-paper-id"
                          className="block text-xs font-medium text-[#A0A0A0]"
                        >
                          Paper ID
                        </label>
                        <input
                          id="assign-paper-id"
                          type="text"
                          required
                          value={assignPaperId}
                          onChange={(e) => setAssignPaperId(e.target.value)}
                          placeholder="Set_23"
                          className={inputCls}
                        />
                      </div>
                    </div>
                    <div>
                      <label
                        htmlFor="assign-centres"
                        className="block text-xs font-medium text-[#A0A0A0]"
                      >
                        Centre IDs
                      </label>
                      <input
                        id="assign-centres"
                        type="text"
                        required
                        value={assignCentresText}
                        onChange={(e) => setAssignCentresText(e.target.value)}
                        placeholder="CENTRE-001, CENTRE-002"
                        className={inputCls}
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={updatingExam}
                      className="cv-btn-secondary border-[#00F56A]/45 text-[#00F56A]"
                    >
                      {updatingExam ? "Updating..." : "Assign Centres & Paper"}
                    </button>
                  </form>
                </div>

                <div className="border-t border-[#22332A] pt-4">
                  <h3 className="text-xs font-semibold text-white">Ecosystem Workflow Gates</h3>
                  <ol className="mt-2.5 space-y-2 text-xs text-[#A0A0A0]">
                    <li className="flex items-center justify-between rounded-xl border border-[#22332A] bg-[#050505] px-3 py-1.5">
                      <span>1. Paper Generation &amp; Watermarking</span>
                      <StatusBadge label="/setter" tone="neutral" />
                    </li>
                    <li className="flex items-center justify-between rounded-xl border border-[#22332A] bg-[#050505] px-3 py-1.5">
                      <span>
                        2. Dual-Boss &amp; {ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM}/
                        {ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES} Trustee Quorum
                      </span>
                      <StatusBadge label="/trustee" tone="neutral" />
                    </li>
                    <li className="flex items-center justify-between rounded-xl border border-[#22332A] bg-[#050505] px-3 py-1.5">
                      <span>3. Centre Delivery &amp; Offline Verify</span>
                      <StatusBadge label="/centre" tone="neutral" />
                    </li>
                  </ol>
                </div>
              </section>
            </div>

            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SearchFilterBar
                  searchQuery={examSearch}
                  onSearchChange={setExamSearch}
                  searchPlaceholder="Search examinations by ID, title, or subject..."
                />
                <button
                  type="button"
                  disabled={loadingExams}
                  onClick={() => void loadExams()}
                  className="cv-btn-secondary"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingExams ? "animate-spin" : ""}`} />
                  {loadingExams ? "Refreshing..." : "Refresh Exams"}
                </button>
              </div>
              {loadingExams && exams.length === 0 ? (
                <LoadingState message="Loading scheduled examinations..." />
              ) : (
                <DataTable
                  columns={examColumns}
                  rows={filteredExams}
                  rowKey={(e) => e.exam_id}
                  emptyTitle="No examination history loaded"
                  emptyDescription="Create an examination above or click Refresh Exams to inspect scheduled examinations."
                />
              )}
            </section>
          </div>
        )}

        {activeTab === "audit" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Tamper-Evident Audit Trail</h2>
                <p className="text-xs text-[#A0A0A0]">
                  Queries <code>GET /api/v1/admin/audit-logs</code>.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleFetchAuditLogs()}
                disabled={loadingLogs}
                className="cv-btn-primary"
              >
                {loadingLogs ? "Refreshing..." : "Load Audit Logs"}
              </button>
            </div>

            {loadingLogs && <LoadingState message="Fetching audit log entries..." />}

            {!loadingLogs && auditLogs.length === 0 && !notice && (
              <ErrorState
                variant="warning"
                title="Awaiting Audit Log Query"
                message="Click 'Load Audit Logs' to query /api/v1/admin/audit-logs from the backend."
              />
            )}

            <SearchFilterBar
              searchQuery={auditSearch}
              onSearchChange={setAuditSearch}
              searchPlaceholder="Filter by actor UID, action, or resource ID..."
              filterLabel="Outcome"
              filterValue={auditOutcomeFilter}
              onFilterChange={setAuditOutcomeFilter}
              filterOptions={[
                { label: "All", value: "all" },
                { label: "Allowed / Success", value: "allowed" },
                { label: "Denied / Rejected", value: "denied" },
              ]}
            />

            <AuditLogTable entries={filteredAuditLogs} />
          </div>
        )}
      </div>

      <ConfirmDialog
        open={confirmRoleOpen}
        title="Confirm Role Assignment"
        description={`Assign role "${ROLE_LABELS[roleForm.role]}" to UID "${roleForm.uid}"? This updates backend Firebase custom claims.`}
        confirmLabel="Assign Role"
        busy={assigningRole}
        onCancel={() => setConfirmRoleOpen(false)}
        onConfirm={() => void handleConfirmRoleAssign()}
      />
    </AppShell>
  );
}
