import { useEffect, useState, type FormEvent } from "react";
import { Link, Navigate } from "react-router-dom";
import { Lock, ShieldCheck } from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { Navbar } from "../components/Navbar";
import { ErrorState, NotificationBanner } from "../components/StateNotice";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { authApi } from "../services/authApi";
import { healthApi } from "../services/healthApi";
import type { HealthResponse, RegistrationStatusCheckResponse } from "../types/api";
import { ROLE_HOME_ROUTES, ROLE_LABELS, USER_ROLES } from "../types/roles";

export function LoginPage() {
  const { user, isConfigured, signIn, error, sessionExpiredNotice, clearSessionExpiredNotice } =
    useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [checkingRegStatus, setCheckingRegStatus] = useState(false);
  const [regStatusResult, setRegStatusResult] = useState<RegistrationStatusCheckResponse | null>(
    null
  );
  const [regStatusError, setRegStatusError] = useState<string | null>(null);

  async function handleCheckRegistrationStatus() {
    setRegStatusError(null);
    setRegStatusResult(null);
    if (!email.trim() || !password) {
      setRegStatusError("Enter your registered email and password above to check approval status.");
      return;
    }
    setCheckingRegStatus(true);
    try {
      const res = await authApi.checkRegistrationStatus({ email: email.trim(), password });
      setRegStatusResult(res);
    } catch (err) {
      setRegStatusError(err instanceof Error ? err.message : "Unable to retrieve status");
    } finally {
      setCheckingRegStatus(false);
    }
  }

  useEffect(() => {
    healthApi
      .check()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  if (user?.role) {
    return <Navigate to={ROLE_HOME_ROUTES[user.role]} replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitError(null);
    setSubmitting(true);
    try {
      await signIn(email, password);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Sign in failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex flex-1 flex-col">
        <Navbar />
        <main className="cv-page-enter mx-auto grid w-full max-w-5xl flex-1 gap-8 px-4 py-10 sm:px-6 lg:grid-cols-2 lg:items-start">
          <section className="cv-card space-y-5 p-6">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/45 text-[#00F56A] shadow-neon-sm">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <h2 className="text-lg font-bold text-white">
                CIPHERVAULT — Secure, Resilient &amp; Traceable Examination Ecosystem
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-[#A0A0A0]">
              Access is governed exclusively by server-verified Firebase ID token custom claims and
              FastAPI backend RBAC dependencies. Client storage never grants privileges.
            </p>

            <div className="rounded-2xl border border-[#22332A] bg-[#050505]/90 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-white">Backend API Readiness</span>
                {health ? (
                  <StatusBadge label={`Online · ${health.environment}`} tone="success" />
                ) : (
                  <StatusBadge label="Unreachable / Offline" tone="warning" />
                )}
              </div>
              <p className="mt-2 font-mono text-[11px] text-[#A0A0A0]">
                Firebase Web SDK:{" "}
                <strong className={isConfigured ? "text-[#00F56A]" : "text-amber-300"}>
                  {isConfigured ? "Configured" : "Not configured (placeholder mode)"}
                </strong>
              </p>
            </div>

            <div>
              <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-[#A0A0A0]">
                Five Authorized Ecosystem Roles
              </p>
              <ul className="mt-2.5 space-y-1.5 text-xs text-white">
                {Object.values(USER_ROLES).map((role) => (
                  <li
                    key={role}
                    className="flex items-center justify-between rounded-xl border border-[#22332A] bg-[#050505]/85 px-3 py-2 transition-colors hover:border-[#00F56A]/40"
                  >
                    <span>{ROLE_LABELS[role]}</span>
                    <code className="font-mono text-[11px] text-[#00F56A]">{role}</code>
                  </li>
                ))}
              </ul>
            </div>
          </section>

          <section className="cv-card border-[#00F56A]/30 p-6 shadow-neon">
            <div className="flex items-center gap-2.5 text-[#00F56A]">
              <Lock className="h-5 w-5" />
              <h1 className="text-lg font-bold text-white">CIPHERVAULT Sign In</h1>
            </div>
            <p className="mt-1 text-xs text-[#A0A0A0]">
              Role-based access powered by Firebase Authentication custom claims.
            </p>

            {sessionExpiredNotice && (
              <div className="mt-4">
                <NotificationBanner
                  item={{
                    id: "session-expired-banner",
                    tone: "warning",
                    title: "Session Expired (10-Minute Policy)",
                    message: sessionExpiredNotice,
                  }}
                  onDismiss={clearSessionExpiredNotice}
                />
              </div>
            )}

            {!isConfigured && (
              <div className="mt-4">
                <ErrorState
                  variant="warning"
                  title="Using FastAPI Backend Session Auth"
                  message="Firebase Web SDK placeholders detected. Sign-in connects directly to POST /api/v1/auth/login on the FastAPI backend."
                />
              </div>
            )}

            {(submitError || error) && (
              <div className="mt-4">
                <ErrorState title="Authentication Error" message={submitError ?? error ?? ""} />
              </div>
            )}

            <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
              <div>
                <label htmlFor="email" className="block text-xs font-medium text-[#A0A0A0]">
                  Institutional Email
                </label>
                <input
                  id="email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 text-sm text-white placeholder:text-[#A0A0A0]/45 focus:border-[#00F56A] focus:outline-none"
                  placeholder="controller@institution.edu"
                />
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <label htmlFor="password" className="block text-xs font-medium text-[#A0A0A0]">
                    Password
                  </label>
                  <Link
                    to="/forgot-password"
                    className="text-xs text-[#00F56A] hover:underline"
                  >
                    Forgot password?
                  </Link>
                </div>
                <input
                  id="password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>
              <button type="submit" disabled={submitting} className="cv-btn-primary w-full py-2.5 text-sm">
                {submitting ? "Authenticating..." : "Sign in"}
              </button>
            </form>

            <div className="mt-5 space-y-3 border-t border-[#22332A] pt-4 text-center text-xs text-[#A0A0A0]">
              <p>
                Need an account?{" "}
                <Link to="/register" className="font-semibold text-[#00F56A] hover:underline">
                  Register account
                </Link>{" "}
                · Super Admin?{" "}
                <Link to="/super-admin" className="font-semibold text-[#00F56A] hover:underline">
                  Dual-Admin Portal
                </Link>
              </p>
              <div>
                <button
                  type="button"
                  disabled={checkingRegStatus}
                  onClick={() => void handleCheckRegistrationStatus()}
                  className="cv-btn-secondary px-3.5 py-1.5 text-[11px]"
                >
                  {checkingRegStatus
                    ? "Checking Approval Status..."
                    : "Check Pending Registration Status"}
                </button>
              </div>
              {regStatusError && <ErrorState title="Status Check Error" message={regStatusError} />}
              {regStatusResult && (
                <div className="rounded-xl border border-[#22332A] bg-[#050505] p-3 text-left text-xs text-white">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] text-[#00F56A]">
                      {regStatusResult.request_id}
                    </span>
                    <StatusBadge
                      label={`${regStatusResult.approval_status} (${regStatusResult.approvals_count}/${regStatusResult.required_approvals})`}
                      tone={
                        regStatusResult.approval_status === "approved"
                          ? "success"
                          : regStatusResult.approval_status === "rejected"
                          ? "danger"
                          : "warning"
                      }
                    />
                  </div>
                  <p className="mt-1.5 text-[11px] text-[#A0A0A0]">
                    {regStatusResult.notification_message}
                  </p>
                </div>
              )}
            </div>
          </section>
        </main>
        <footer className="border-t border-[#22332A] px-4 py-4 text-center font-mono text-[11px] text-[#A0A0A0]">
          CIPHERVAULT &middot; AES-256-GCM Paper Vault, Dual-Admin Governance &amp; Offline Verification
        </footer>
      </div>
    </div>
  );
}
