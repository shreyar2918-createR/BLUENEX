import { Link } from "react-router-dom";
import { ShieldAlert } from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { Navbar } from "../components/Navbar";
import { useAuth } from "../context/AuthContext";
import { ROLE_HOME_ROUTES, ROLE_LABELS } from "../types/roles";

export function UnauthorizedPage() {
  const { user, signOut } = useAuth();

  return (
    <div className="relative flex min-h-screen flex-col bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex flex-1 flex-col">
        <Navbar />
        <main className="cv-page-enter mx-auto w-full max-w-lg flex-1 px-4 py-14">
          <section className="rounded-2xl border border-rose-500/45 bg-[#151515] p-6 shadow-2xl">
            <div className="flex items-center gap-2.5 text-rose-400">
              <ShieldAlert className="h-6 w-6" />
              <h1 className="text-lg font-bold text-white">Access Restricted</h1>
            </div>
            <p className="mt-2.5 text-xs leading-relaxed text-[#A0A0A0]">
              {user?.role ? (
                <>
                  You are currently signed in as{" "}
                  <strong className="text-white">{ROLE_LABELS[user.role]}</strong>. Your verified
                  CIPHERVAULT backend role claim does not permit access to the requested resource.
                </>
              ) : (
                "Your CIPHERVAULT session does not carry the required role claim for this workspace."
              )}
            </p>
            <div className="mt-5 flex flex-wrap gap-3">
              {user?.role ? (
                <Link to={ROLE_HOME_ROUTES[user.role]} className="cv-btn-primary px-4 py-2">
                  Go to your workspace
                </Link>
              ) : (
                <Link to="/login" className="cv-btn-primary px-4 py-2">
                  Return to Sign In
                </Link>
              )}
              {user && (
                <button
                  type="button"
                  onClick={() => void signOut()}
                  className="cv-btn-secondary px-4 py-2"
                >
                  Sign out
                </button>
              )}
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}
