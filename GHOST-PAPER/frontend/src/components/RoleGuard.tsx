import type { ReactNode } from "react";
import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { ROLE_HOME_ROUTES, ROLE_LABELS, type UserRole } from "../types/roles";
import { LoadingState } from "./StateNotice";

export interface RoleGuardProps {
  allowedRoles: UserRole[];
  children: ReactNode;
}

export function RoleGuard({ allowedRoles, children }: RoleGuardProps) {
  const { user, loading, refreshClaims } = useAuth();

  if (loading) {
    return (
      <div className="mx-auto mt-16 max-w-md px-4">
        <LoadingState message="Verifying CIPHERVAULT session and role claim..." />
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (!user.role) {
    return (
      <div className="mx-auto mt-12 max-w-lg rounded-2xl border border-amber-400/40 bg-[#151515] p-6 text-sm text-amber-200">
        <h2 className="font-semibold text-white">Role Claim Pending</h2>
        <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
          Your account is authenticated, but no CIPHERVAULT role claim has been provisioned by the
          Super Admin / Controller on the backend yet.
        </p>
        <div className="mt-4 flex gap-3">
          <button
            type="button"
            onClick={() => void refreshClaims()}
            className="rounded-xl bg-amber-500 px-3.5 py-2 text-xs font-semibold text-[#050505] hover:bg-amber-400"
          >
            Refresh Role Claim
          </button>
          <Link to="/login" className="cv-btn-secondary px-3.5 py-2">
            Return to Sign In
          </Link>
        </div>
      </div>
    );
  }

  if (!allowedRoles.includes(user.role)) {
    return (
      <div className="mx-auto mt-12 max-w-lg rounded-2xl border border-rose-500/45 bg-[#151515] p-6 text-sm text-rose-200">
        <h2 className="font-semibold text-white">Access Restricted</h2>
        <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
          Signed in as <strong className="text-white">{ROLE_LABELS[user.role]}</strong>. You do not
          have permission to access this workspace. Authorization is enforced on both routes and the
          FastAPI backend.
        </p>
        <div className="mt-4 flex gap-3">
          <Link to={ROLE_HOME_ROUTES[user.role]} className="cv-btn-primary px-4 py-2">
            Go to your workspace
          </Link>
          <Link
            to="/unauthorized"
            className="rounded-xl border border-rose-500/45 px-3.5 py-2 text-xs font-medium text-rose-300 hover:bg-rose-950/40"
          >
            View Access Policy
          </Link>
        </div>
      </div>
    );
  }

  return <>{children}</>;
}
