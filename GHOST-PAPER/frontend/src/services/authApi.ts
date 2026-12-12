import { apiRequest, type TokenProvider } from "./apiClient";
import type {
  AuthLoginRequest,
  AuthLogoutResponse,
  AuthRegisterRequest,
  AuthSessionResponse,
  AuthUserPayload,
  PendingRegisterRequest,
  PendingRegisterResponse,
  RegistrationStatusCheckRequest,
  RegistrationStatusCheckResponse,
  SuperAdminLoginRequest,
} from "../types/api";

export const authApi = {
  register: (payload: AuthRegisterRequest) =>
    apiRequest<AuthSessionResponse>("/auth/register", {
      method: "POST",
      body: payload,
    }),

  submitRegistrationRequest: (payload: PendingRegisterRequest) =>
    apiRequest<PendingRegisterResponse>("/auth/register-request", {
      method: "POST",
      body: payload,
    }),

  checkRegistrationStatus: (payload: RegistrationStatusCheckRequest) =>
    apiRequest<RegistrationStatusCheckResponse>("/auth/registration-status", {
      method: "POST",
      body: payload,
    }),

  login: (payload: AuthLoginRequest) =>
    apiRequest<AuthSessionResponse>("/auth/login", {
      method: "POST",
      body: payload,
    }),

  superAdminLogin: (payload: SuperAdminLoginRequest) =>
    apiRequest<AuthSessionResponse>("/auth/super-admin/login", {
      method: "POST",
      body: payload,
    }),

  logout: (getToken?: TokenProvider) =>
    apiRequest<AuthLogoutResponse>("/auth/logout", {
      method: "POST",
      getToken,
    }),

  me: (getToken?: TokenProvider) =>
    apiRequest<AuthUserPayload>("/auth/me", {
      method: "GET",
      getToken,
    }),
};
