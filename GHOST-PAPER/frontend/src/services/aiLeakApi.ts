import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  FingerprintRegisterRequest,
  FingerprintRegisterResponse,
  LeakScanReportDocument,
  LeakScanRequest,
  LeakTraceReportResponse,
  PaperLeakageAnalysisResponse,
  PaperLeakageAnalyzeRequest,
  PaperLeakageReportDocument,
} from "../types/api";

export const aiLeakApi = {
  registerFingerprint: (payload: FingerprintRegisterRequest, getToken: TokenProvider) =>
    apiRequest<FingerprintRegisterResponse>("/ai-leak/fingerprints", {
      method: "POST",
      body: payload,
      getToken,
    }),

  scanSuspectedLeak: (payload: LeakScanRequest, getToken: TokenProvider) =>
    apiRequest<LeakTraceReportResponse>("/ai-leak/scan", {
      method: "POST",
      body: payload,
      getToken,
    }),

  listScans: (getToken: TokenProvider) =>
    apiRequest<LeakTraceReportResponse[]>("/ai-leak/scans", {
      method: "GET",
      getToken,
    }),

  getScanReport: (scanId: string, getToken: TokenProvider) =>
    apiRequest<LeakScanReportDocument>(`/ai-leak/scans/${encodeURIComponent(scanId)}/report`, {
      method: "GET",
      getToken,
    }),

  analyzePaperLeakage: (payload: PaperLeakageAnalyzeRequest, getToken: TokenProvider) =>
    apiRequest<PaperLeakageAnalysisResponse>("/ai-leak/analyze-paper", {
      method: "POST",
      body: payload,
      getToken,
    }),

  listPaperAnalyses: (getToken: TokenProvider) =>
    apiRequest<PaperLeakageAnalysisResponse[]>("/ai-leak/paper-analyses", {
      method: "GET",
      getToken,
    }),

  getPaperAnalysisReport: (analysisId: string, getToken: TokenProvider) =>
    apiRequest<PaperLeakageReportDocument>(
      `/ai-leak/paper-analyses/${encodeURIComponent(analysisId)}/report`,
      {
        method: "GET",
        getToken,
      }
    ),
};
