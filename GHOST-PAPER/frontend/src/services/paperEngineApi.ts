import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  ArchiveSetListResponse,
  ConfidentialAnswerKeyResponse,
  PaperDraftResponse,
  PaperGenerateRequest,
  PaperMetadataResponse,
  PaperPreviewResponse,
  PaperValidateRequest,
  PaperValidationReport,
  SealPaperResponse,
  StudentPaperResponse,
  T5ModelStatus,
  T5StemGenerateRequest,
  T5StemGenerateResponse,
  WatermarkEmbedRequest,
} from "../types/api";

export const paperEngineApi = {
  listArchiveSets: (getToken: TokenProvider) =>
    apiRequest<ArchiveSetListResponse>("/papers/sets", {
      method: "GET",
      getToken,
    }),

  getArchiveSetPaper: (setId: string, getToken: TokenProvider) =>
    apiRequest<StudentPaperResponse>(`/papers/sets/${encodeURIComponent(setId)}`, {
      method: "GET",
      getToken,
    }),

  getPaperMetadata: (paperId: string, getToken: TokenProvider) =>
    apiRequest<PaperMetadataResponse>(`/papers/${encodeURIComponent(paperId)}/metadata`, {
      method: "GET",
      getToken,
    }),

  previewPaper: (paperId: string, limit: number, getToken: TokenProvider) =>
    apiRequest<PaperPreviewResponse>(
      `/papers/${encodeURIComponent(paperId)}/preview?limit=${limit}`,
      {
        method: "GET",
        getToken,
      }
    ),

  retrieveStudentPaper: (paperId: string, getToken: TokenProvider) =>
    apiRequest<StudentPaperResponse>(`/papers/${encodeURIComponent(paperId)}`, {
      method: "GET",
      getToken,
    }),

  getAnswerKey: (paperId: string, getToken: TokenProvider) =>
    apiRequest<ConfidentialAnswerKeyResponse>(
      `/papers/${encodeURIComponent(paperId)}/answer-key`,
      {
        method: "GET",
        getToken,
      }
    ),

  validatePaper: (payload: PaperValidateRequest, getToken: TokenProvider) =>
    apiRequest<PaperValidationReport>("/papers/validate", {
      method: "POST",
      body: payload,
      getToken,
    }),

  getModelStatus: (getToken: TokenProvider) =>
    apiRequest<T5ModelStatus>("/papers/model/status", {
      method: "GET",
      getToken,
    }),

  generateMlStem: (payload: T5StemGenerateRequest, getToken: TokenProvider) =>
    apiRequest<T5StemGenerateResponse>("/papers/ml-stem", {
      method: "POST",
      body: payload,
      getToken,
    }),

  generatePaper: (payload: PaperGenerateRequest, getToken: TokenProvider) =>
    apiRequest<PaperDraftResponse>("/papers/generate", {
      method: "POST",
      body: payload,
      getToken,
    }),

  embedWatermarks: (payload: WatermarkEmbedRequest, getToken: TokenProvider) =>
    apiRequest<SealPaperResponse>("/papers/watermark", {
      method: "POST",
      body: payload,
      getToken,
    }),
};
