import { apiRequest, type TokenProvider } from "./apiClient";
import type { HealthResponse } from "../types/api";

export const healthApi = {
  check: () => apiRequest<HealthResponse>("/health"),
  verifyBackendSessionProbe: (getToken: TokenProvider) =>
    apiRequest<HealthResponse>("/health", { method: "GET", getToken }),
};
