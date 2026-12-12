import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  CentreDashboardResponse,
  CentrePaperDownloadResponse,
  CentreReleaseVerdictResponse,
  CentreReleaseVerifyRequest,
  OfflineBundleManifest,
  OfflineBundleRequest,
} from "../types/api";

export const offlineApi = {
  getCentreDashboard: (centreId: string | null | undefined, getToken: TokenProvider) => {
    const query = centreId ? `?centre_id=${encodeURIComponent(centreId)}` : "";
    return apiRequest<CentreDashboardResponse>(`/offline/dashboard${query}`, {
      method: "GET",
      getToken,
    });
  },

  downloadCentrePaper: (
    paperId: string,
    centreId: string | null | undefined,
    getToken: TokenProvider
  ) => {
    const query = centreId ? `?centre_id=${encodeURIComponent(centreId)}` : "";
    return apiRequest<CentrePaperDownloadResponse>(
      `/offline/papers/${encodeURIComponent(paperId)}/download${query}`,
      {
        method: "GET",
        getToken,
      }
    );
  },

  requestBundleManifest: (payload: OfflineBundleRequest, getToken: TokenProvider) =>
    apiRequest<OfflineBundleManifest>("/offline/bundle", {
      method: "POST",
      body: payload,
      getToken,
    }),

  verifyCentreRelease: (payload: CentreReleaseVerifyRequest, getToken: TokenProvider) =>
    apiRequest<CentreReleaseVerdictResponse>("/offline/verify", {
      method: "POST",
      body: payload,
      getToken,
    }),
};
