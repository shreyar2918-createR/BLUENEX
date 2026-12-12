import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { KeyRound } from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { Navbar } from "../components/Navbar";
import { ErrorState, NotificationBanner } from "../components/StateNotice";
import { useAuth } from "../context/AuthContext";

export function ForgotPasswordPage() {
  const { isConfigured, resetPassword } = useAuth();
  const [email, setEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSent(false);
    setSubmitting(true);
    try {
      await resetPassword(email);
      setSent(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send reset email");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex flex-1 flex-col">
        <Navbar />
        <main className="cv-page-enter mx-auto w-full max-w-md flex-1 px-4 py-12">
          <section className="cv-card border-[#00F56A]/30 p-6 shadow-neon">
            <div className="flex items-center gap-2.5 text-[#00F56A]">
              <KeyRound className="h-5 w-5" />
              <h1 className="text-lg font-bold text-white">CIPHERVAULT — Reset Password</h1>
            </div>
            <p className="mt-1.5 text-xs text-[#A0A0A0]">
              Request a CIPHERVAULT Firebase Authentication password reset email for your
              institutional account.
            </p>

            {!isConfigured && (
              <div className="mt-4">
                <ErrorState
                  variant="warning"
                  title="Firebase Authentication Unavailable"
                  message="Configure frontend/.env with Firebase project settings before requesting password resets."
                />
              </div>
            )}

            {error && (
              <div className="mt-4">
                <ErrorState title="Reset Request Error" message={error} />
              </div>
            )}

            {sent && (
              <div className="mt-4">
                <NotificationBanner
                  item={{
                    id: "reset-sent",
                    tone: "success",
                    title: "Reset Email Requested",
                    message: "If an account exists for that email, a reset link has been sent.",
                  }}
                />
              </div>
            )}

            <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
              <div>
                <label htmlFor="reset-email" className="block text-xs font-medium text-[#A0A0A0]">
                  Institutional Email
                </label>
                <input
                  id="reset-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="mt-1 w-full rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2.5 text-sm text-white focus:border-[#00F56A] focus:outline-none"
                  placeholder="user@institution.edu"
                />
              </div>
              <button
                type="submit"
                disabled={submitting || !isConfigured}
                className="cv-btn-primary w-full py-2.5 text-sm"
              >
                {submitting ? "Sending..." : "Send Reset Link"}
              </button>
            </form>

            <p className="mt-5 border-t border-[#22332A] pt-4 text-center text-xs text-[#A0A0A0]">
              Back to{" "}
              <Link to="/login" className="font-semibold text-[#00F56A] hover:underline">
                Sign in
              </Link>
            </p>
          </section>
        </main>
      </div>
    </div>
  );
}
