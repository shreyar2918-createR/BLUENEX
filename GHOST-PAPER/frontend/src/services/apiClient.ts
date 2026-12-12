import type { ErrorResponsePayload, ValidationErrorDetail } from "../types/api";

export type TokenProvider = () => Promise<string | null>;

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly detail: string | ValidationErrorDetail[] | null;

  constructor(
    status: number,
    message: string,
    errorCode = `HTTP_${status}`,
    detail: string | ValidationErrorDetail[] | null = null
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.detail = detail;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isNotImplemented(): boolean {
    return this.status === 501;
  }

  get isServiceUnavailable(): boolean {
    return this.status === 503;
  }
}

export function formatApiError(err: unknown): {
  title: string;
  message: string;
  variant: "warning" | "error";
} {
  if (err instanceof ApiError) {
    if (err.isNotImplemented) {
      return {
        title: "Backend Module Not Yet Implemented (HTTP 501)",
        message: err.message,
        variant: "warning",
      };
    }
    if (err.isUnauthorized) {
      return {
        title: "Authentication Required (HTTP 401)",
        message: `${err.message}. Sign in with a valid Firebase account to continue.`,
        variant: "error",
      };
    }
    if (err.isForbidden) {
      return {
        title: "Access Denied by Backend RBAC (HTTP 403)",
        message: err.message,
        variant: "error",
      };
    }
    if (err.isServiceUnavailable) {
      return {
        title: "Backend Auth Service Unavailable (HTTP 503)",
        message: err.message,
        variant: "warning",
      };
    }
    if (err.status === 422 && Array.isArray(err.detail)) {
      const summary = err.detail
        .map((item) => `${item.loc.join(".")}: ${item.msg}`)
        .join("; ");
      return {
        title: "Validation Error (HTTP 422)",
        message: summary || err.message,
        variant: "error",
      };
    }
    return {
      title: `API Error (${err.errorCode})`,
      message: err.message,
      variant: "error",
    };
  }

  return {
    title: "Request Error",
    message: err instanceof Error ? err.message : "Unable to reach backend API",
    variant: "error",
  };
}

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000/api/v1";

type UnauthorizedHandler = (reason?: string) => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (typeof configured === "string" && configured.trim().length > 0) {
    return configured.replace(/\/+$/, "");
  }
  return DEFAULT_API_BASE_URL;
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  getToken?: TokenProvider;
  signal?: AbortSignal;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, getToken, signal } = options;
  const headers: Record<string, string> = {
    Accept: "application/json",
  };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (getToken) {
    const token = await getToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }

  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const response = await fetch(`${getApiBaseUrl()}${normalizedPath}`, {
    method,
    headers,
    credentials: "include",
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });

  if (!response.ok) {
    let message = response.statusText || "Request failed";
    let errorCode = `HTTP_${response.status}`;
    let detail: string | ValidationErrorDetail[] | null = null;

    try {
      const errJson = (await response.json()) as Partial<ErrorResponsePayload> & {
        detail?: string | ValidationErrorDetail[];
      };
      if (typeof errJson.message === "string" && errJson.message.length > 0) {
        message = errJson.message;
      } else if (typeof errJson.detail === "string" && errJson.detail.length > 0) {
        message = errJson.detail;
      }
      if (typeof errJson.error_code === "string" && errJson.error_code.length > 0) {
        errorCode = errJson.error_code;
      }
      if (errJson.detail !== undefined) {
        detail = errJson.detail;
      }
    } catch {
      // Preserve HTTP statusText when body is not JSON
    }

    if (
      response.status === 401 &&
      unauthorizedHandler &&
      !normalizedPath.startsWith("/auth/login") &&
      !normalizedPath.startsWith("/auth/super-admin/login") &&
      !normalizedPath.startsWith("/auth/registration-status")
    ) {
      unauthorizedHandler(message);
    }

    throw new ApiError(response.status, message, errorCode, detail);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}
