import { Link, useLocation } from "react-router-dom";
import { LogOut, Terminal } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ROLE_HOME_ROUTES, ROLE_LABELS } from "../types/roles";
import { CipherVaultLogo } from "./CipherVaultLogo";

export function Navbar() {
  const { user, signOut } = useAuth();
  const location = useLocation();
  const isLanding = location.pathname === "/";

  return (
    <header className="sticky top-0 z-40 px-4 pt-4 sm:px-6">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 rounded-2xl border border-[#22332A] bg-[#050505]/85 px-4 py-2.5 shadow-lg backdrop-blur-xl">
        <Link to="/" className="group flex items-center gap-2 focus:outline-none">
          <CipherVaultLogo compact subtitle="Zero-Trust Exam Security" />
        </Link>

        {isLanding && !user && (
          <nav
            aria-label="Landing sections"
            className="hidden items-center gap-6 text-xs font-medium text-[#A0A0A0] md:flex"
          >
            <a href="#architecture" className="transition-colors hover:text-[#00F56A]">
              Architecture
            </a>
            <a href="#security-layers" className="transition-colors hover:text-[#00F56A]">
              Security Layers
            </a>
            <a href="#roles" className="transition-colors hover:text-[#00F56A]">
              Ecosystem Roles
            </a>
          </nav>
        )}

        <nav className="flex shrink-0 items-center gap-2 text-xs">
          {user ? (
            <>
              {user.role && (
                <Link
                  to={ROLE_HOME_ROUTES[user.role]}
                  className="whitespace-nowrap rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/55 px-3 py-1.5 font-mono text-[11px] font-semibold text-[#00F56A] transition-all hover:bg-[#123D2B]"
                >
                  {ROLE_LABELS[user.role]}
                </Link>
              )}
              <span className="hidden font-mono text-[11px] text-[#A0A0A0] sm:inline">
                {user.email ?? user.uid}
              </span>
              <button
                type="button"
                onClick={() => void signOut()}
                className="cv-btn-secondary whitespace-nowrap px-3 py-1.5"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out
              </button>
            </>
          ) : (
            <>
              <Link
                to="/super-admin"
                className="hidden whitespace-nowrap items-center gap-1.5 rounded-xl border border-[#00F56A]/35 bg-[#123D2B]/35 px-3 py-1.5 font-medium text-[#00F56A] transition-all hover:border-[#00F56A] hover:bg-[#123D2B]/65 sm:inline-flex"
              >
                <Terminal className="h-3.5 w-3.5" />
                Super Admin Portal
              </Link>
              <Link
                to="/register"
                className="whitespace-nowrap rounded-xl border border-[#22332A] bg-[#151515] px-3 py-1.5 font-medium text-white transition-colors hover:border-[#00F56A]/50 hover:text-[#00F56A]"
              >
                Register
              </Link>
              <Link
                to="/login"
                className="cv-btn-primary whitespace-nowrap px-3.5 py-1.5"
              >
                Sign in
              </Link>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}
