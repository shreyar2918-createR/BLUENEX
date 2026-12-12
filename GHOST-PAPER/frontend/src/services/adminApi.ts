import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  ApiKeyMetadataResponse,
  ApiKeyRotateResponse,
  AuditLogEntry,
  DualAdminDecisionRequest,
  ExamAssignCentresRequest,
  ExamCreateRequest,
  ExamStatusResponse,
  ExamStatusUpdateRequest,
  HealthResponse,
  RegistrationApprovalItem,
  SecurityStatusMap,
  UserProfileResponse,
  UserRoleAssignRequest,
} from "../types/api";

export const adminApi = {
  getHealth: () => apiRequest<HealthResponse>("/health"),

  listUsers: (getToken: TokenProvider) =>
    apiRequest<UserProfileResponse[]>("/admin/users", {
      method: "GET",
      getToken,
    }),

  listRegistrations: (getToken: TokenProvider) =>
    apiRequest<RegistrationApprovalItem[]>("/admin/registrations", {
      method: "GET",
      getToken,
    }),

  decideRegistration: (
    requestId: string,
    payload: DualAdminDecisionRequest,
    getToken: TokenProvider
  ) =>
    apiRequest<RegistrationApprovalItem>(
      `/admin/registrations/${encodeURIComponent(requestId)}/decision`,
      {
        method: "POST",
        body: payload,
        getToken,
      }
    ),

  assignUserRole: (payload: UserRoleAssignRequest, getToken: TokenProvider) =>
    apiRequest<UserProfileResponse>("/admin/users/role", {
      method: "POST",
      body: payload,
      getToken,
    }),

  listExams: (getToken: TokenProvider) =>
    apiRequest<ExamStatusResponse[]>("/admin/exams", {
      method: "GET",
      getToken,
    }),

  createExam: (payload: ExamCreateRequest, getToken: TokenProvider) =>
    apiRequest<ExamStatusResponse>("/admin/exams", {
      method: "POST",
      body: payload,
      getToken,
    }),

  updateExamStatus: (examId: string, payload: ExamStatusUpdateRequest, getToken: TokenProvider) =>
    apiRequest<ExamStatusResponse>(`/admin/exams/${encodeURIComponent(examId)}/status`, {
      method: "PATCH",
      body: payload,
      getToken,
    }),

  assignExamCentres: (examId: string, payload: ExamAssignCentresRequest, getToken: TokenProvider) =>
    apiRequest<ExamStatusResponse>(`/admin/exams/${encodeURIComponent(examId)}/assign`, {
      method: "POST",
      body: payload,
      getToken,
    }),

  listAuditLogs: (getToken: TokenProvider) =>
    apiRequest<AuditLogEntry[]>("/admin/audit-logs", {
      method: "GET",
      getToken,
    }),

  listApiKeys: (getToken: TokenProvider) =>
    apiRequest<ApiKeyMetadataResponse[]>("/admin/api-keys", {
      method: "GET",
      getToken,
    }),

  rotateApiKey: (
    scope: ApiKeyMetadataResponse["scope"],
    getToken: TokenProvider
  ) =>
    apiRequest<ApiKeyRotateResponse>("/admin/api-keys/rotate", {
      method: "POST",
      body: { scope },
      getToken,
    }),

  revokeApiKey: (keyId: string, getToken: TokenProvider) =>
    apiRequest<{ key_id: string; scope: string; active: boolean }>(
      `/admin/api-keys/${encodeURIComponent(keyId)}/revoke`,
      {
        method: "POST",
        getToken,
      }
    ),

  getSecurityStatus: (getToken: TokenProvider) =>
    apiRequest<SecurityStatusMap>("/admin/security-status", {
      method: "GET",
      getToken,
    }),
};
