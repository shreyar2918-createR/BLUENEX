import "@testing-library/jest-dom";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/config/firebase", () => ({
  isFirebaseConfigured: false,
  firebaseApp: null,
  firebaseAuth: null,
  firestoreDb: null,
}));

import App, { AppRoutes } from "../src/App";
import * as AuthModule from "../src/context/AuthContext";
import { AuthProvider } from "../src/context/AuthContext";
import { adminApi } from "../src/services/adminApi";
import { aiLeakApi } from "../src/services/aiLeakApi";
import { ApiError, formatApiError } from "../src/services/apiClient";
import { authApi } from "../src/services/authApi";
import { offlineApi } from "../src/services/offlineApi";
import { paperEngineApi } from "../src/services/paperEngineApi";
import { securityApi } from "../src/services/securityApi";
import { USER_ROLES, type UserRole } from "../src/types/roles";

function mockAuthenticatedUser(role: UserRole) {
  vi.spyOn(AuthModule, "useAuth").mockReturnValue({
    user: {
      uid: `uid-${role}`,
      email: `${role}@ghostpaper.edu`,
      role,
      centreId: role === USER_ROLES.EXAMINATION_CENTRE ? "CENTRE-001" : null,
    },
    loading: false,
    isConfigured: true,
    error: null,
    sessionRemainingSeconds: 600,
    sessionExpiredNotice: null,
    clearSessionExpiredNotice: () => {},
    signIn: async () => {},
    superAdminSignIn: async () => {},
    register: async () => {},
    resetPassword: async () => {},
    refreshClaims: async () => {},
    signOut: async () => {},
    getIdToken: async () => "mock-token",
  });
}

describe("CIPHERVAULT App & Role Dashboards", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders the CIPHERVAULT landing page at / and sign-in shell with all five roles at /login", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({ status: "ok" }),
    } as Response);

    render(<App />);
    expect(screen.getByRole("heading", { level: 1, name: /ZERO-TRUST/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Enter Workspace/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Dual Super Admin Portal/i })).toBeInTheDocument();
    cleanup();

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/login"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );
    expect(screen.getByText(/CIPHERVAULT Sign In/i)).toBeInTheDocument();
    expect(screen.getByText("Super Admin / Controller")).toBeInTheDocument();
    expect(screen.getByText("Question Setter")).toBeInTheDocument();
    expect(screen.getByText("Trustee")).toBeInTheDocument();
    expect(screen.getByText("Examination Centre")).toBeInTheDocument();
    expect(screen.getByText("Investigation Team")).toBeInTheDocument();
  });

  it("renders registration, password reset, and unauthorized routes", () => {
    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/register"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );
    expect(screen.getByRole("heading", { name: /Register Account/i })).toBeInTheDocument();
    cleanup();

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/forgot-password"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );
    expect(screen.getByRole("heading", { name: /Reset Password/i })).toBeInTheDocument();
    cleanup();

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/unauthorized"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );
    expect(screen.getByRole("heading", { name: /Access Restricted/i })).toBeInTheDocument();
  });

  it("renders each role-specific dashboard and enforces unauthorized navigation", () => {
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);
    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(screen.getByText("Super Admin / Controller Workspace")).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.QUESTION_SETTER);
    render(
      <MemoryRouter initialEntries={["/setter"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(screen.getByText("Question Setter & Paper Generation Workspace")).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.QUESTION_SETTER);
    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(screen.getByText("Access Restricted")).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.TRUSTEE);
    render(
      <MemoryRouter initialEntries={["/trustee"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(screen.getByText("Trustee Approval & Security Governance")).toBeInTheDocument();
    expect(screen.getByText("Restricted Metadata Visibility")).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.EXAMINATION_CENTRE);
    render(
      <MemoryRouter initialEntries={["/centre"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(
      screen.getByText("Examination Centre Release & Offline Verification")
    ).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.INVESTIGATION_TEAM);
    render(
      <MemoryRouter initialEntries={["/investigation"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    expect(screen.getByText("Leak Investigation & Forensic Analysis")).toBeInTheDocument();
    expect(
      screen.getByText(/Human Review Mandatory — No Automated Accusations/i)
    ).toBeInTheDocument();
  });

  it("supports responsive mobile navigation drawer toggle", () => {
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);
    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    const openBtn = screen.getByRole("button", { name: /Open navigation/i });
    fireEvent.click(openBtn);
    expect(screen.getByRole("button", { name: /Close navigation/i })).toBeInTheDocument();
  });

  it("validates the 200-byte offline payload limit on Examination Centre page", () => {
    mockAuthenticatedUser(USER_ROLES.EXAMINATION_CENTRE);
    render(
      <MemoryRouter initialEntries={["/centre"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    const oversized = btoa("a".repeat(201));
    fireEvent.change(screen.getByLabelText(/Challenge Nonce/i), {
      target: { value: "nonce-12345678" },
    });
    fireEvent.change(screen.getByLabelText(/Signed Payload/i), {
      target: { value: oversized },
    });
    fireEvent.change(screen.getByLabelText(/Signature \(Base64\)/i), {
      target: { value: "c2ln" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Verify Offline Authorization/i }));

    expect(screen.getByText("Payload Size Violation")).toBeInTheDocument();
  });

  it("formats HTTP 501, 401, and 403 errors honestly without faking success", () => {
    const err501 = formatApiError(new ApiError(501, "Reserved for Member 3"));
    expect(err501.title).toContain("501");
    expect(err501.variant).toBe("warning");

    const err401 = formatApiError(new ApiError(401, "Authentication required"));
    expect(err401.title).toContain("401");
    expect(err401.variant).toBe("error");

    const err403 = formatApiError(new ApiError(403, "Forbidden"));
    expect(err403.title).toContain("403");
    expect(err403.variant).toBe("error");
  });

  it("connects login, session restoration, and logout through backend authApi", async () => {
    sessionStorage.clear();
    const loginSpy = vi.spyOn(authApi, "login").mockResolvedValue({
      authenticated: true,
      user: {
        uid: "usr_123",
        email: "trustee@institution.edu",
        role: USER_ROLES.TRUSTEE,
        centre_id: null,
        active: true,
      },
      access_token: "body.sig",
      token_type: "bearer",
      expires_at_utc: new Date(Date.now() + 600_000).toISOString(),
    });
    const logoutSpy = vi.spyOn(authApi, "logout").mockResolvedValue({
      authenticated: false,
      message: "Session terminated",
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/login"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.change(screen.getByLabelText(/Institutional Email/i), {
      target: { value: "trustee@institution.edu" },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: "StrongPassword123" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Sign in$/i }));

    await waitFor(() => {
      expect(screen.getByText("Trustee Approval & Security Governance")).toBeInTheDocument();
    });
    expect(loginSpy).toHaveBeenCalledWith({
      email: "trustee@institution.edu",
      password: "StrongPassword123",
    });
    expect(sessionStorage.getItem("gp_access_token")).toBe("body.sig");
    cleanup();

    // Simulate page reload session restoration via authApi.me
    const meSpy = vi.spyOn(authApi, "me").mockResolvedValue({
      uid: "usr_123",
      email: "trustee@institution.edu",
      role: USER_ROLES.TRUSTEE,
      centre_id: null,
      active: true,
      expires_at_utc: new Date(Date.now() + 600_000).toISOString(),
    });

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Trustee Approval & Security Governance")).toBeInTheDocument();
    });
    expect(meSpy).toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Sign out/i }));
    await waitFor(() => {
      expect(screen.getByText(/CIPHERVAULT Sign In/i)).toBeInTheDocument();
    });
    expect(logoutSpy).toHaveBeenCalled();
    expect(sessionStorage.getItem("gp_access_token")).toBeNull();
  });

  it("loads archive sets, runs validation, and renders student-safe paper preview on QuestionSetterPage", async () => {
    mockAuthenticatedUser(USER_ROLES.QUESTION_SETTER);

    const listSpy = vi.spyOn(paperEngineApi, "listArchiveSets").mockResolvedValue({
      total_sets: 33,
      original_set_id: "Set_23",
      sets: [
        {
          set_id: "Set_23",
          set_number: 23,
          is_original_set: true,
          question_count: 90,
          answer_key_count: 90,
          topics_count: 10,
          duplicate_question_texts: 20,
          student_paper_sha256: "a".repeat(64),
          validation_valid: false,
        },
      ],
    });
    const statusSpy = vi.spyOn(paperEngineApi, "getModelStatus").mockResolvedValue({
      model_name: "Avinash250325/T5BaseQuestionGeneration",
      transformers_installed: false,
      torch_installed: false,
      download_enabled: false,
      loaded: false,
      device: "cpu",
      fallback_reason: "Optional ML dependencies are not installed.",
    });
    const validateSpy = vi.spyOn(paperEngineApi, "validatePaper").mockResolvedValue({
      source_id: "Set_23",
      valid: false,
      total_questions: 90,
      unique_question_ids: 90,
      unique_question_texts: 70,
      duplicate_question_ids: 0,
      duplicate_question_texts: 20,
      invalid_options_count: 0,
      missing_or_invalid_answers_count: 0,
      topic_counts: { Kinematics: 9 },
      difficulty_metadata_present: false,
      setter_metadata_present: false,
      checks: [
        { name: "total_questions", passed: true, detail: "90/90" },
        { name: "unique_question_texts", passed: false, detail: "20 duplicate question texts" },
      ],
      subject_matter_verified: false,
      disclaimer: "Structural and constraint validation only; subject-matter correctness requires human review.",
    });
    const previewSpy = vi.spyOn(paperEngineApi, "previewPaper").mockResolvedValue({
      paper_id: "Set_23",
      source: "archive",
      question_count: 90,
      sample_size: 1,
      questions: [
        {
          question_number: 1,
          question_id: "Q-0001",
          subject: "Physics",
          topic: "Kinematics",
          question: "What is the SI unit of velocity?",
          option_A: "m/s",
          option_B: "m/s^2",
          option_C: "N",
          option_D: "J",
        },
      ],
      validation: {
        source_id: "Set_23",
        valid: false,
        total_questions: 90,
        unique_question_ids: 90,
        unique_question_texts: 70,
        duplicate_question_ids: 0,
        duplicate_question_texts: 20,
        invalid_options_count: 0,
        missing_or_invalid_answers_count: 0,
        topic_counts: { Kinematics: 9 },
        difficulty_metadata_present: false,
        setter_metadata_present: false,
        checks: [],
        subject_matter_verified: false,
        disclaimer: "Structural only",
      },
      answer_key_included: false,
    });
    const genSpy = vi
      .spyOn(paperEngineApi, "generatePaper")
      .mockRejectedValue(new ApiError(422, "A validated question_pool is required."));

    render(
      <MemoryRouter initialEntries={["/setter"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalled();
      expect(statusSpy).toHaveBeenCalled();
    });
    expect(screen.getByText(/Original set marker: Set_23/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Validate Set/i }));
    await waitFor(() => {
      expect(validateSpy).toHaveBeenCalledWith(
        { set_id: "Set_23", require_difficulty_and_setter: false },
        expect.any(Function)
      );
    });
    expect(screen.getByText(/Validation Report — Set_23/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Preview \(10 Qs\)/i }));
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledWith("Set_23", 10, expect.any(Function));
    });
    expect(screen.getByText(/What is the SI unit of velocity\?/i)).toBeInTheDocument();
    expect(screen.getByText(/answer keys excluded/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Request 90-Question Paper/i }));
    await waitFor(() => {
      expect(genSpy).toHaveBeenCalled();
    });
    expect(screen.getByText(/A validated question_pool is required\./i)).toBeInTheDocument();
  });

  it("enforces frontend route guards across unauthorized roles and never persists role or token in localStorage", () => {
    localStorage.clear();
    const unauthorizedCases: Array<{ role: UserRole; forbiddenPath: string }> = [
      { role: USER_ROLES.EXAMINATION_CENTRE, forbiddenPath: "/setter" },
      { role: USER_ROLES.EXAMINATION_CENTRE, forbiddenPath: "/controller" },
      { role: USER_ROLES.TRUSTEE, forbiddenPath: "/setter" },
      { role: USER_ROLES.INVESTIGATION_TEAM, forbiddenPath: "/centre" },
      { role: USER_ROLES.QUESTION_SETTER, forbiddenPath: "/investigation" },
    ];

    for (const testCase of unauthorizedCases) {
      mockAuthenticatedUser(testCase.role);
      render(
        <MemoryRouter initialEntries={[testCase.forbiddenPath]}>
          <AppRoutes />
        </MemoryRouter>
      );
      expect(screen.getByText("Access Restricted")).toBeInTheDocument();
      cleanup();
    }

    expect(localStorage.length).toBe(0);
  });

  it("loads trustee governance queue, requires rejection reason, submits approval, and authorizes release", async () => {
    mockAuthenticatedUser(USER_ROLES.TRUSTEE);

    vi.spyOn(securityApi, "listPendingApprovals")
      .mockResolvedValueOnce({
        total_papers: 1,
        papers: [
          {
            paper_id: "Set_23",
            exam_id: "EXAM-2026-PHY",
            status: "pending_approvals",
            required_approvals: 3,
            current_approvals: 2,
            total_trustees: 5,
            distinct_trustee_ids: ["trustee-a", "trustee-b"],
            quorum_met: false,
            audit_hash: "c".repeat(64),
            released_at_utc: null,
            my_decision: null,
          },
        ],
      })
      .mockResolvedValueOnce({
        total_papers: 1,
        papers: [
          {
            paper_id: "Set_23",
            exam_id: "EXAM-2026-PHY",
            status: "quorum_met",
            required_approvals: 3,
            current_approvals: 3,
            total_trustees: 5,
            distinct_trustee_ids: ["trustee-a", "trustee-b", "uid-trustee"],
            quorum_met: true,
            audit_hash: "c".repeat(64),
            released_at_utc: null,
            my_decision: {
              paper_id: "Set_23",
              exam_id: "EXAM-2026-PHY",
              approved: true,
              reason: null,
              decided_at_utc: "2026-12-11T03:55:00Z",
              paper_status: "quorum_met",
            },
          },
        ],
      })
      .mockResolvedValue({
        total_papers: 1,
        papers: [
          {
            paper_id: "Set_23",
            exam_id: "EXAM-2026-PHY",
            status: "released",
            required_approvals: 3,
            current_approvals: 3,
            total_trustees: 5,
            distinct_trustee_ids: ["trustee-a", "trustee-b", "uid-trustee"],
            quorum_met: true,
            audit_hash: "e".repeat(64),
            released_at_utc: "2026-12-11T04:00:00Z",
            my_decision: {
              paper_id: "Set_23",
              exam_id: "EXAM-2026-PHY",
              approved: true,
              reason: null,
              decided_at_utc: "2026-12-11T03:55:00Z",
              paper_status: "released",
            },
          },
        ],
      });
    vi.spyOn(securityApi, "getMyDecisions").mockResolvedValue({
      trustee_uid: "uid-trustee",
      total_decisions: 0,
      decisions: [],
    });
    vi.spyOn(paperEngineApi, "getPaperMetadata").mockResolvedValue({
      paper_id: "Set_23",
      source: "archive",
      exam_id: null,
      set_number: 23,
      is_original_set: true,
      question_count: 90,
      topics_count: 10,
      topic_distribution: { Kinematics: 9 },
      setter_distribution: null,
      difficulty_distribution: null,
      paper_sha256: "d".repeat(64),
      validation_valid: false,
      has_answer_key: true,
    });
    const approveSpy = vi.spyOn(securityApi, "submitTrusteeApproval").mockResolvedValue({
      paper_id: "Set_23",
      exam_id: "EXAM-2026-PHY",
      required_approvals: 3,
      current_approvals: 3,
      distinct_trustee_ids: ["trustee-a", "trustee-b", "uid-trustee"],
      quorum_met: true,
      status: "quorum_met",
    });
    const releaseSpy = vi.spyOn(securityApi, "authorizeRelease").mockResolvedValue({
      paper_id: "Set_23",
      exam_id: "EXAM-2026-PHY",
      authorized: true,
      quorum_met: true,
      audit_hash: "e".repeat(64),
      released_at_utc: "2026-12-11T04:00:00Z",
    });

    render(
      <MemoryRouter initialEntries={["/trustee"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Safe Paper Metadata \(Set_23\)/i)).toBeInTheDocument();
    });
    expect(screen.getByText("2 / 3")).toBeInTheDocument();

    // Selecting Reject without reason blocks submission cleanly
    fireEvent.click(screen.getByRole("button", { name: /Reject \/ Hold/i }));
    fireEvent.click(screen.getByRole("button", { name: /Submit Trustee Vote/i }));
    expect(screen.getByText("Rejection Reason Required")).toBeInTheDocument();

    // Approve release -> opens ConfirmDialog -> confirms vote -> enables Authorize Release
    fireEvent.click(screen.getByRole("button", { name: /Approve Release/i }));
    fireEvent.click(screen.getByRole("button", { name: /Submit Trustee Vote/i }));
    const confirmBtn = await screen.findByRole("button", { name: /^Approve$/i });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(approveSpy).toHaveBeenCalledWith(
        {
          paper_id: "Set_23",
          exam_id: "EXAM-2026-PHY",
          approved: true,
          reason: null,
        },
        expect.any(Function)
      );
    });
    expect(screen.getByText("3 / 3")).toBeInTheDocument();

    const releaseBtn = screen.getByRole("button", { name: /Authorize Release/i });
    fireEvent.click(releaseBtn);
    await waitFor(() => {
      expect(releaseSpy).toHaveBeenCalledWith("Set_23", expect.any(Function));
    });
    expect(screen.getByText("AUTHORIZED")).toBeInTheDocument();
  });

  it("loads assigned examinations on ExaminationCentrePage and retrieves student-safe paper without answer keys", async () => {
    mockAuthenticatedUser(USER_ROLES.EXAMINATION_CENTRE);

    const dashSpy = vi.spyOn(offlineApi, "getCentreDashboard").mockResolvedValue({
      centre_id: "CENTRE-001",
      assigned_exams: [
        {
          exam_id: "EXAM-2026-PHY",
          title: "Physics Mock",
          subject_code: "PHY101",
          exam_status: "ready",
          scheduled_start_utc: "2026-12-11T03:00:00Z",
          scheduled_end_utc: "2026-12-11T07:00:00Z",
          paper_id: "Set_23",
          quorum_met: true,
          paper_released: true,
          window_open: true,
          availability_note: "Examination schedule and status verified.",
        },
      ],
      recent_verifications: [],
      notifications: [
        {
          timestamp_utc: "2026-12-11T04:00:00Z",
          level: "success",
          title: "Paper Ready for EXAM-2026-PHY",
          message: "Paper Set_23 passed trustee quorum and is inside active exam window.",
        },
      ],
    });
    const downloadSpy = vi.spyOn(offlineApi, "downloadCentrePaper").mockResolvedValue({
      paper_id: "Set_23",
      exam_id: "EXAM-2026-PHY",
      centre_id: "CENTRE-001",
      question_count: 90,
      paper_sha256: "f".repeat(64),
      watermark_sha256: "a".repeat(64),
      questions: [
        {
          question_number: 1,
          question_id: "Q-0001",
          subject: "Physics",
          topic: "Kinematics",
          question: "State Newton's second law.",
          option_A: "F=ma",
          option_B: "E=mc^2",
          option_C: "V=IR",
          option_D: "P=IV",
        },
      ],
      answer_key_included: false,
      downloaded_at_utc: "2026-12-11T04:05:00Z",
    });

    render(
      <MemoryRouter initialEntries={["/centre"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(dashSpy).toHaveBeenCalledWith("CENTRE-001", expect.any(Function));
    });
    expect(screen.getByText(/Physics Mock \(PHY101\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Paper Ready for EXAM-2026-PHY/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Download Paper$/i }));
    await waitFor(() => {
      expect(downloadSpy).toHaveBeenCalledWith("Set_23", "CENTRE-001", expect.any(Function));
    });
    expect(screen.getByText(/Delivered Student Paper — Set_23 \(CENTRE-001\)/i)).toBeInTheDocument();
    expect(screen.getByText(/State Newton's second law\./i)).toBeInTheDocument();
  });

  it("loads exams, assigns centres, and updates examination lifecycle status on ControllerDashboardPage", async () => {
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);

    vi.spyOn(adminApi, "getHealth").mockResolvedValue({
      status: "ok",
      service: "CIPHERVAULT API",
      environment: "development",
      firebase_configured: false,
      firebase_initialized: false,
    });
    const listExamsSpy = vi.spyOn(adminApi, "listExams").mockResolvedValue([
      {
        exam_id: "EXAM-CTRL-1",
        title: "Controller Lifecycle Exam",
        subject_code: "SCI101",
        status: "scheduled",
        scheduled_start_utc: "2026-12-11T04:00:00Z",
        scheduled_end_utc: "2026-12-11T08:00:00Z",
        required_trustee_quorum: 3,
        paper_id: "Set_23",
        assigned_centre_ids: ["CENTRE-001"],
      },
    ]);
    const assignSpy = vi.spyOn(adminApi, "assignExamCentres").mockResolvedValue({
      exam_id: "EXAM-CTRL-1",
      title: "Controller Lifecycle Exam",
      subject_code: "SCI101",
      status: "scheduled",
      scheduled_start_utc: "2026-12-11T04:00:00Z",
      scheduled_end_utc: "2026-12-11T08:00:00Z",
      required_trustee_quorum: 3,
      paper_id: "Set_23",
      assigned_centre_ids: ["CENTRE-001", "CENTRE-002"],
    });
    const statusSpy = vi.spyOn(adminApi, "updateExamStatus").mockResolvedValue({
      exam_id: "EXAM-CTRL-1",
      title: "Controller Lifecycle Exam",
      subject_code: "SCI101",
      status: "active",
      scheduled_start_utc: "2026-12-11T04:00:00Z",
      scheduled_end_utc: "2026-12-11T08:00:00Z",
      required_trustee_quorum: 3,
      paper_id: "Set_23",
      assigned_centre_ids: ["CENTRE-001", "CENTRE-002"],
    });

    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole("tab", { name: /Examination Management/i }));
    await waitFor(() => {
      expect(listExamsSpy).toHaveBeenCalled();
    });
    expect(screen.getByText("EXAM-CTRL-1")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Assign Centres & Paper/i }));
    await waitFor(() => {
      expect(assignSpy).toHaveBeenCalledWith(
        "EXAM-CTRL-1",
        { paper_id: "Set_23", centre_ids: ["CENTRE-001", "CENTRE-002"] },
        expect.any(Function)
      );
    });
    expect(screen.getByText(/Examination Centres Assigned/i)).toBeInTheDocument();

    const statusSelect = screen.getByLabelText(/Lifecycle status for EXAM-CTRL-1/i);
    fireEvent.change(statusSelect, { target: { value: "active" } });
    await waitFor(() => {
      expect(statusSpy).toHaveBeenCalledWith(
        "EXAM-CTRL-1",
        { status: "active" },
        expect.any(Function)
      );
    });
    expect(screen.getByText(/EXAM-CTRL-1 transitioned to "active"/i)).toBeInTheDocument();
  });

  it("loads user directory and rotates stage API keys on ControllerDashboardPage", async () => {
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);
    vi.spyOn(adminApi, "getHealth").mockResolvedValue({
      status: "ok",
      service: "CIPHERVAULT API",
      environment: "development",
      firebase_configured: false,
      firebase_initialized: false,
    });
    vi.spyOn(adminApi, "listUsers").mockResolvedValue([
      {
        uid: "usr_setter_01",
        email: "setter1@institution.edu",
        role: USER_ROLES.QUESTION_SETTER,
        centre_id: null,
        active: true,
      },
    ]);
    vi.spyOn(adminApi, "listApiKeys").mockResolvedValue([
      {
        key_id: "key_dual_01",
        scope: "dual_boss",
        description: "Dual-Boss gate key",
        key_prefix: "ak_dualb",
        active: true,
        created_at_utc: "2026-12-11T00:00:00Z",
      },
    ]);
    const rotateSpy = vi.spyOn(adminApi, "rotateApiKey").mockResolvedValue({
      metadata: {
        key_id: "key_dual_02",
        scope: "dual_boss",
        description: "Rotated",
        key_prefix: "ak_dual2",
        active: true,
        created_at_utc: "2026-12-11T01:00:00Z",
      },
      api_key: "ak_dual2_one_time_secret_token",
    });

    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("setter1@institution.edu")).toBeInTheDocument();
    });
    expect(screen.getByText("key_dual_01")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Rotate dual_boss/i }));
    await waitFor(() => {
      expect(rotateSpy).toHaveBeenCalledWith("dual_boss", expect.any(Function));
    });
    expect(screen.getByText("ak_dual2_one_time_secret_token")).toBeInTheDocument();
  });

  it("loads persisted leak scans and displays forensic Markdown report on InvestigationDashboardPage", async () => {
    mockAuthenticatedUser(USER_ROLES.INVESTIGATION_TEAM);
    vi.spyOn(aiLeakApi, "listScans").mockResolvedValue([
      {
        scan_id: "SCN-PERSIST01",
        exam_id: "Set_23",
        document_name: "leaked-notes.txt",
        investigation_status: "confirmed_leak",
        leak_detected: true,
        overall_risk: "CRITICAL",
        detection_mode: "token_cosine",
        recommendations: ["Quarantine paper set immediately."],
        matches: [
          {
            paper_id: "Set_23",
            question_id: "Q-001",
            centre_id: "CENTRE-501",
            confidence_score: 0.99,
            similarity_score: 1.0,
            classification: "EXACT_MATCH",
          },
        ],
      },
    ]);
    const reportSpy = vi.spyOn(aiLeakApi, "getScanReport").mockResolvedValue({
      scan_id: "SCN-PERSIST01",
      report: {
        scan_id: "SCN-PERSIST01",
        exam_id: "Set_23",
        document_name: "leaked-notes.txt",
        investigation_status: "confirmed_leak",
        leak_detected: true,
        matches: [],
      },
      markdown: "# CIPHERVAULT — Leak Investigation Report (`SCN-PERSIST01`)\nRisk: CRITICAL",
    });

    render(
      <MemoryRouter initialEntries={["/investigation"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("SCN-PERSIST01")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /^Report$/i }));
    await waitFor(() => {
      expect(reportSpy).toHaveBeenCalledWith("SCN-PERSIST01", expect.any(Function));
    });
    expect(screen.getByText(/Leak Investigation Report/i)).toBeInTheDocument();
  });

  it("submits pending dual-admin registration request and renders SuperAdminPortalPage", async () => {
    const regReqSpy = vi.spyOn(authApi, "submitRegistrationRequest").mockResolvedValue({
      request_id: "REG-778899",
      uid: "usr_pend_01",
      email: "newtrustee@institution.edu",
      full_name: "Dr. Meera Iyer",
      requested_role: USER_ROLES.TRUSTEE,
      organization: "State Exam Board",
      approval_status: "pending",
      authenticated: false,
      message: "Registration submitted and awaiting dual Super Admin approval.",
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/register"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.change(screen.getByLabelText(/Full Name/i), {
      target: { value: "Dr. Meera Iyer" },
    });
    fireEvent.change(screen.getByLabelText(/Institutional Email/i), {
      target: { value: "newtrustee@institution.edu" },
    });
    fireEvent.change(screen.getByLabelText(/Requested Role/i), {
      target: { value: "trustee" },
    });
    fireEvent.change(screen.getByLabelText(/Institution \/ Organization/i), {
      target: { value: "State Exam Board" },
    });
    fireEvent.change(screen.getByLabelText(/Identification \/ Supporting Details/i), {
      target: { value: "TRUSTEE-REG-90" },
    });
    fireEvent.change(screen.getByLabelText(/^Password \(min 8 chars\)$/i), {
      target: { value: "StrongPassword123!" },
    });
    fireEvent.change(screen.getByLabelText(/^Confirm Password$/i), {
      target: { value: "StrongPassword123!" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: /Submit Registration for Dual-Admin Approval/i })
    );

    await waitFor(() => {
      expect(regReqSpy).toHaveBeenCalled();
    });
    expect(screen.getByText(/Pending Dual-Admin Approval \(REG-778899\)/i)).toBeInTheDocument();
  });

  it("reviews dual-admin registration queue and runs paper-vs-bank leakage analysis", async () => {
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);
    vi.spyOn(adminApi, "getHealth").mockResolvedValue({
      status: "ok",
      service: "CIPHERVAULT API",
      environment: "development",
      firebase_configured: false,
      firebase_initialized: false,
    });
    vi.spyOn(adminApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(adminApi, "listApiKeys").mockResolvedValue([]);
    vi.spyOn(paperEngineApi, "listArchiveSets").mockResolvedValue({
      total_sets: 33,
      original_set_id: "Set_23",
      sets: [],
    });
    vi.spyOn(aiLeakApi, "listPaperAnalyses").mockResolvedValue([]);
    vi.spyOn(adminApi, "listRegistrations").mockResolvedValue([
      {
        request_id: "REG-QUEUE-01",
        uid: "usr_q_01",
        email: "applicant@institution.edu",
        full_name: "Applicant One",
        requested_role: USER_ROLES.QUESTION_SETTER,
        organization: "CS Dept",
        supporting_info: "FAC-110",
        status: "pending",
        approvals_count: 1,
        required_approvals: 2,
        decisions: [],
        notification_message: "1 of 2 Super Admin approvals recorded.",
        created_at_utc: "2026-12-11T00:00:00Z",
      },
    ]);
    const decideSpy = vi.spyOn(adminApi, "decideRegistration").mockResolvedValue({
      request_id: "REG-QUEUE-01",
      uid: "usr_q_01",
      email: "applicant@institution.edu",
      full_name: "Applicant One",
      requested_role: USER_ROLES.QUESTION_SETTER,
      organization: "CS Dept",
      supporting_info: "FAC-110",
      status: "approved",
      approvals_count: 2,
      required_approvals: 2,
      decisions: [],
      notification_message: "Approved by both Super Administrators.",
      created_at_utc: "2026-12-11T00:00:00Z",
    });

    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("REG-QUEUE-01")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /^Approve$/i }));
    await waitFor(() => {
      expect(decideSpy).toHaveBeenCalledWith(
        "REG-QUEUE-01",
        expect.objectContaining({ approved: true }),
        expect.any(Function)
      );
    });
    expect(await screen.findByText(/Registration APPROVED/i)).toBeInTheDocument();
    cleanup();

    mockAuthenticatedUser(USER_ROLES.INVESTIGATION_TEAM);
    vi.spyOn(aiLeakApi, "listScans").mockResolvedValue([]);
    vi.spyOn(aiLeakApi, "listPaperAnalyses").mockResolvedValue([]);
    const analyzeSpy = vi.spyOn(aiLeakApi, "analyzePaperLeakage").mockResolvedValue({
      analysis_id: "LKA-9988",
      exam_id: "EXAM-2026-CS101",
      paper_id: "Set_23",
      total_paper_questions: 90,
      total_bank_questions: 2970,
      exact_match_count: 2,
      near_duplicate_count: 3,
      semantic_similarity_count: 5,
      no_match_count: 80,
      exact_match_percentage: 2.22,
      near_duplicate_percentage: 3.33,
      semantic_similarity_percentage: 5.56,
      overall_overlap_percentage: 5.56,
      denominator_definition: "N=90 paper questions",
      thresholds_used: {
        exact_threshold: 0.95,
        near_duplicate_threshold: 0.8,
        semantic_threshold: 0.62,
      },
      detection_mode: "token_cosine_plus_bigram_jaccard",
      evaluation_disclaimer: "Conceptual similarity is not proof of leakage.",
      topic_breakdown: [],
      question_evidence: [],
      generated_at_utc: "2026-12-11T00:00:00Z",
    });

    render(
      <MemoryRouter initialEntries={["/investigation"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole("button", { name: /Analyze Paper Against Bank/i }));
    await waitFor(() => {
      expect(analyzeSpy).toHaveBeenCalled();
    });
    expect(screen.getByText(/Leakage Analysis Completed \(LKA-9988\)/i)).toBeInTheDocument();
    expect(screen.getAllByText(/5.56%/i).length).toBeGreaterThanOrEqual(1);
  });

  it("renders landing role showcase and Super Admin live Dual-Boss & Encryption monitor", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({ status: "ok" }),
    } as Response);

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );

    const trusteeButton = screen.getByRole("button", { name: /Trustee\s+trustee/i });
    fireEvent.click(trusteeButton);
    expect(screen.getByText(/3-of-5 Quorum Vault/i)).toBeInTheDocument();
    cleanup();

    vi.restoreAllMocks();
    mockAuthenticatedUser(USER_ROLES.SUPER_ADMIN);
    vi.spyOn(adminApi, "getHealth").mockResolvedValue({
      status: "ok",
      service: "CIPHERVAULT API",
      environment: "development",
      firebase_configured: false,
      firebase_initialized: false,
    });
    vi.spyOn(adminApi, "listAuditLogs").mockResolvedValue([]);
    vi.spyOn(adminApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(adminApi, "listApiKeys").mockResolvedValue([]);
    vi.spyOn(adminApi, "listExams").mockResolvedValue([]);
    vi.spyOn(adminApi, "listRegistrations").mockResolvedValue([]);
    vi.spyOn(paperEngineApi, "listArchiveSets").mockResolvedValue({
      total_sets: 33,
      original_set_id: "Set_23",
      sets: [],
    });
    vi.spyOn(aiLeakApi, "listPaperAnalyses").mockResolvedValue([]);
    const secSpy = vi.spyOn(adminApi, "getSecurityStatus").mockResolvedValue({
      SUPER_ADMIN_1_ACCOUNT: "CONFIGURED",
      SUPER_ADMIN_2_ACCOUNT: "CONFIGURED",
      SUPER_ADMIN_1_CODE: "CONFIGURED",
      SUPER_ADMIN_2_CODE: "CONFIGURED",
      BOSS_1_CODE: "CONFIGURED",
      BOSS_2_CODE: "CONFIGURED",
      DUAL_BOSS_API_KEY: "CONFIGURED",
      SPLIT_STORE_API_KEY: "CONFIGURED",
      COMBINE_API_KEY: "CONFIGURED",
      VERIFY_API_KEY: "CONFIGURED",
      SESSION_SECRET: "CONFIGURED",
      MASTER_KEK_SECRET: "CONFIGURED",
    });

    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(secSpy).toHaveBeenCalled();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Security & Dual-Boss Monitor/i }));
    await waitFor(() => {
      expect(screen.getByText(/Live Security & Key Verification Matrix/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Zero-Trust Cryptographic Pipeline/i)).toBeInTheDocument();
    expect(screen.getByText("SUPER_ADMIN_1_CODE")).toBeInTheDocument();
    expect(screen.getByText("BOSS_1_CODE")).toBeInTheDocument();
  });
});
