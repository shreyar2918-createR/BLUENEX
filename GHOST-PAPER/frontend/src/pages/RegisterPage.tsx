import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { UserPlus } from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { Navbar } from "../components/Navbar";
import { ErrorState, NotificationBanner } from "../components/StateNotice";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { authApi } from "../services/authApi";
import type { NormalRegistrationRole, PendingRegisterResponse } from "../types/api";
import { ROLE_LABELS, USER_ROLES } from "../types/roles";

export function RegisterPage() {
  const { isConfigured } = useAuth();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [requestedRole, setRequestedRole] = useState<NormalRegistrationRole>("question_setter");
  const [organization, setOrganization] = useState("");
  const [centreId, setCentreId] = useState("");
  const [supportingInfo, setSupportingInfo] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingReceipt, setPendingReceipt] = useState<PendingRegisterResponse | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setPendingReceipt(null);

    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    if (!fullName.trim() || !organization.trim() || !supportingInfo.trim()) {
      setError("Full name, organization, and supporting identification details are required.");
      return;
    }
    if (requestedRole === USER_ROLES.EXAMINATION_CENTRE && !centreId.trim()) {
      setError("Please specify your Examination Centre ID.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await authApi.submitRegistrationRequest({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        requested_role: requestedRole,
        organization: organization.trim(),
        supporting_info: supportingInfo.trim(),
        centre_id: requestedRole === USER_ROLES.EXAMINATION_CENTRE ? centreId.trim() : null,
      });
      setPendingReceipt(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex flex-1 flex-col">
        <Navbar />
        <main className="cv-page-enter mx-auto w-full max-w-xl flex-1 px-4 py-10 sm:px-6">
          <section className="cv-card border-[#00F56A]/30 p-6 shadow-neon sm:p-7">
            <div className="flex items-center gap-2.5 text-[#00F56A]">
              <UserPlus className="h-5 w-5" />
              <h1 className="text-lg font-bold text-white">CIPHERVAULT — Register Account</h1>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
              New accounts enter a pending state and require independent approval from{" "}
              <strong className="text-white">both Super Administrators</strong> before access is
              activated. Super Admin accounts cannot be self-registered.
            </p>

            {!isConfigured && (
              <div className="mt-4">
                <ErrorState
                  variant="warning"
                  title="Using FastAPI Dual-Admin Approval Queue"
                  message="Registration requests are submitted via POST /api/v1/auth/register-request and routed to both Super Administrators."
                />
              </div>
            )}

            {error && (
              <div className="mt-4">
                <ErrorState title="Registration Error" message={error} />
              </div>
            )}

            {pendingReceipt && (
              <div className="mt-4 space-y-2">
                <NotificationBanner
                  item={{
                    id: "reg-pending-success",
                    tone: "info",
                    title: `Pending Dual-Admin Approval (${pendingReceipt.request_id})`,
                    message: pendingReceipt.message,
                  }}
                />
                <div className="flex items-center justify-between rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs">
                  <span className="text-[#A0A0A0]">
                    Requested Role:{" "}
                    <strong className="text-white">
                      {ROLE_LABELS[pendingReceipt.requested_role]}
                    </strong>
                  </span>
                  <StatusBadge label="Pending 0/2 Admins" tone="warning" />
                </div>
              </div>
            )}

            <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="reg-fullname" className="block text-xs font-medium text-[#A0A0A0]">
                    Full Name
                  </label>
                  <input
                    id="reg-fullname"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Dr. A. Sharma"
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="reg-email" className="block text-xs font-medium text-[#A0A0A0]">
                    Institutional Email
                  </label>
                  <input
                    id="reg-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                    placeholder="member@institution.edu"
                  />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="reg-role" className="block text-xs font-medium text-[#A0A0A0]">
                    Requested Role
                  </label>
                  <select
                    id="reg-role"
                    value={requestedRole}
                    onChange={(e) => setRequestedRole(e.target.value as NormalRegistrationRole)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  >
                    <option value={USER_ROLES.QUESTION_SETTER}>Question Setter</option>
                    <option value={USER_ROLES.TRUSTEE}>Trustee</option>
                    <option value={USER_ROLES.EXAMINATION_CENTRE}>Examination Centre</option>
                    <option value={USER_ROLES.INVESTIGATION_TEAM}>Investigation Team</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="reg-org" className="block text-xs font-medium text-[#A0A0A0]">
                    Institution / Organization
                  </label>
                  <input
                    id="reg-org"
                    type="text"
                    required
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="National Examination Board"
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
              </div>

              {requestedRole === USER_ROLES.EXAMINATION_CENTRE && (
                <div>
                  <label htmlFor="reg-centre" className="block text-xs font-medium text-[#A0A0A0]">
                    Assigned Examination Centre ID
                  </label>
                  <input
                    id="reg-centre"
                    type="text"
                    required
                    value={centreId}
                    onChange={(e) => setCentreId(e.target.value)}
                    placeholder="CENTRE-001"
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
              )}

              <div>
                <label htmlFor="reg-support" className="block text-xs font-medium text-[#A0A0A0]">
                  Identification / Supporting Details
                </label>
                <input
                  id="reg-support"
                  type="text"
                  required
                  value={supportingInfo}
                  onChange={(e) => setSupportingInfo(e.target.value)}
                  placeholder="Employee ID / Accreditation Reference"
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="reg-password" className="block text-xs font-medium text-[#A0A0A0]">
                    Password (min 8 chars)
                  </label>
                  <input
                    id="reg-password"
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="reg-confirm" className="block text-xs font-medium text-[#A0A0A0]">
                    Confirm Password
                  </label>
                  <input
                    id="reg-confirm"
                    type="password"
                    required
                    minLength={8}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  />
                </div>
              </div>

              <button type="submit" disabled={submitting} className="cv-btn-primary w-full py-2.5 text-sm">
                {submitting ? "Submitting Request..." : "Submit Registration for Dual-Admin Approval"}
              </button>
            </form>

            <p className="mt-5 border-t border-[#22332A] pt-4 text-center text-xs text-[#A0A0A0]">
              Already approved?{" "}
              <Link to="/login" className="font-semibold text-[#00F56A] hover:underline">
                Sign in
              </Link>
            </p>
          </section>
        </main>
        <footer className="border-t border-[#22332A] px-4 py-4 text-center font-mono text-[11px] text-[#A0A0A0]">
          CIPHERVAULT &middot; Dual Super Administrator Onboarding
        </footer>
      </div>
    </div>
  );
}
