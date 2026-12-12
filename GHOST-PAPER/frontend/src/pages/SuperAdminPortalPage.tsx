import { useState, type FormEvent } from "react";
import { Link, Navigate } from "react-router-dom";
import { KeyRound, ShieldAlert, ShieldCheck } from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { Navbar } from "../components/Navbar";
import { ErrorState, NotificationBanner } from "../components/StateNotice";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { formatApiError } from "../services/apiClient";
import { ROLE_HOME_ROUTES } from "../types/roles";

export function SuperAdminPortalPage() {
  const { user, superAdminSignIn, sessionExpiredNotice, clearSessionExpiredNotice } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [adminCode, setAdminCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<{ title: string; message: string } | null>(null);

  if (user?.role) {
    return <Navigate to={ROLE_HOME_ROUTES[user.role]} replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitError(null);
    clearSessionExpiredNotice();
    setSubmitting(true);
    try {
      await superAdminSignIn(email, password, adminCode);
    } catch (err) {
      const formatted = formatApiError(err);
      setSubmitError({ title: formatted.title, message: formatted.message });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex flex-1 flex-col">
        <Navbar />
        <main className="cv-page-enter mx-auto grid w-full max-w-4xl flex-1 gap-8 px-4 py-10 sm:px-6 lg:grid-cols-2 lg:items-start">
          <section className="cv-card space-y-4 p-6">
            <div className="flex items-center gap-2.5 text-[#00F56A]">
              <ShieldCheck className="h-5 w-5" />
              <h2 className="text-base font-bold text-white">
                CIPHERVAULT Dual Super Administrator Governance
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-[#A0A0A0]">
              Exactly two authorized Super Administrator accounts govern registration approvals and
              high-privilege cryptographic workflows. Each Super Admin holds an individual account
              and unique backend-verified authorization code.
            </p>
            <div className="space-y-2 rounded-2xl border border-[#22332A] bg-[#050505]/90 p-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-[#A0A0A0]">Authorized Super Admins</span>
                <StatusBadge label="Maximum 2 Accounts" tone="info" />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[#A0A0A0]">Session Policy</span>
                <StatusBadge label="10-Minute Hard Expiry" tone="warning" />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[#A0A0A0]">Self-Registration</span>
                <StatusBadge label="Blocked on Backend" tone="danger" />
              </div>
            </div>
            <div className="rounded-xl border border-[#22332A] bg-[#123D2B]/25 p-3 text-[11px] text-[#A0A0A0]">
              <ShieldAlert className="mb-0.5 inline h-3.5 w-3.5 text-[#00F56A]" /> Each decision
              requires independent authentication; one administrator cannot vote for the other.
            </div>
          </section>

          <section className="cv-card border-[#00F56A]/35 p-6 shadow-neon">
            <div className="flex items-center gap-2.5 text-[#00F56A]">
              <KeyRound className="h-5 w-5" />
              <h1 className="text-lg font-bold text-white">
                CIPHERVAULT Super Admin Portal Sign In
              </h1>
            </div>
            <p className="mt-1 text-xs text-[#A0A0A0]">
              Authenticate via <code>POST /api/v1/auth/super-admin/login</code> with your
              individual credentials and unique Super Admin authorization code.
            </p>

            {sessionExpiredNotice && (
              <div className="mt-4">
                <NotificationBanner
                  item={{
                    id: "sa-expired",
                    tone: "warning",
                    title: "Session Expired",
                    message: sessionExpiredNotice,
                  }}
                  onDismiss={clearSessionExpiredNotice}
                />
              </div>
            )}

            {submitError && (
              <div className="mt-4">
                <ErrorState title={submitError.title} message={submitError.message} />
              </div>
            )}

            <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
              <div>
                <label htmlFor="sa-email" className="block text-xs font-medium text-[#A0A0A0]">
                  Super Admin Email
                </label>
                <input
                  id="sa-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin1@institution.edu"
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="sa-password" className="block text-xs font-medium text-[#A0A0A0]">
                  Password
                </label>
                <input
                  id="sa-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="sa-code" className="block text-xs font-medium text-[#A0A0A0]">
                  Unique Super Admin Authorization Code
                </label>
                <input
                  id="sa-code"
                  type="password"
                  required
                  value={adminCode}
                  onChange={(e) => setAdminCode(e.target.value)}
                  placeholder="Individual Super Admin authorization code"
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 font-mono text-xs text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>
              <button type="submit" disabled={submitting} className="cv-btn-primary w-full py-2.5 text-sm">
                {submitting ? "Verifying Super Admin..." : "Authenticate as Super Admin"}
              </button>
            </form>

            <p className="mt-5 border-t border-[#22332A] pt-4 text-center text-xs text-[#A0A0A0]">
              Standard role sign in?{" "}
              <Link to="/login" className="font-semibold text-[#00F56A] hover:underline">
                Return to User Sign In
              </Link>
            </p>
          </section>
        </main>
        <footer className="border-t border-[#22332A] px-4 py-4 text-center font-mono text-[11px] text-[#A0A0A0]">
          CIPHERVAULT &middot; Restricted Dual-Admin Security Portal
        </footer>
      </div>
    </div>
  );
}
