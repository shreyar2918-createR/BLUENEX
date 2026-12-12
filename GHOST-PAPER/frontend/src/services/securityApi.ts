import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  PendingApprovalsListResponse,
  QuorumStatusResponse,
  ReleaseAuthorizationResponse,
  TrusteeApprovalRequest,
  TrusteeDecisionHistoryResponse,
  VaultSealRequest,
} from "../types/api";

export const securityApi = {
  listPendingApprovals: (getToken: TokenProvider) =>
    apiRequest<PendingApprovalsListResponse>("/security/pending", {
      method: "GET",
      getToken,
    }),

  getMyDecisions: (getToken: TokenProvider) =>
    apiRequest<TrusteeDecisionHistoryResponse>("/security/decisions/me", {
      method: "GET",
      getToken,
    }),

  sealPaper: (payload: VaultSealRequest, getToken: TokenProvider) =>
    apiRequest<QuorumStatusResponse>("/security/seal", {
      method: "POST",
      body: payload,
      getToken,
    }),

  submitTrusteeApproval: (payload: TrusteeApprovalRequest, getToken: TokenProvider) =>
    apiRequest<QuorumStatusResponse>("/security/approve", {
      method: "POST",
      body: payload,
      getToken,
    }),

  getQuorumStatus: (paperId: string, getToken: TokenProvider) =>
    apiRequest<QuorumStatusResponse>(`/security/quorum/${encodeURIComponent(paperId)}`, {
      method: "GET",
      getToken,
    }),

  authorizeRelease: (paperId: string, getToken: TokenProvider) =>
    apiRequest<ReleaseAuthorizationResponse>(`/security/release/${encodeURIComponent(paperId)}`, {
      method: "POST",
      getToken,
    }),
};
