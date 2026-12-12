import { NavLink } from "react-router-dom";
import {
  Building2,
  FileText,
  KeyRound,
  LayoutDashboard,
  SearchCode,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ECOSYSTEM_CONSTRAINTS } from "../types/api";
import { USER_ROLES, type UserRole } from "../types/roles";
import { CipherVaultLogo } from "./CipherVaultLogo";

interface NavItem {
  to: string;
  label: string;
  roles: UserRole[];
  icon: typeof LayoutDashboard;
}

const NAV_ITEMS: NavItem[] = [
  {
    to: "/controller",
    label: "Controller & Exams",
    roles: [USER_ROLES.SUPER_ADMIN],
    icon: LayoutDashboard,
  },
  {
    to: "/setter",
    label: "Question Setter",
    roles: [USER_ROLES.QUESTION_SETTER, USER_ROLES.SUPER_ADMIN],
    icon: FileText,
  },
  {
    to: "/trustee",
    label: "Trustee & Security",
    roles: [USER_ROLES.TRUSTEE, USER_ROLES.SUPER_ADMIN],
    icon: KeyRound,
  },
  {
    to: "/centre",
    label: "Examination Centre",
    roles: [USER_ROLES.EXAMINATION_CENTRE, USER_ROLES.SUPER_ADMIN],
    icon: Building2,
  },
  {
    to: "/investigation",
    label: "Leak Investigation",
    roles: [USER_ROLES.INVESTIGATION_TEAM, USER_ROLES.SUPER_ADMIN],
    icon: SearchCode,
  },
];

export interface SidebarProps {
  mobileOpen: boolean;
  onClose: () => void;
}

export function Sidebar({ mobileOpen, onClose }: SidebarProps) {
  const { user } = useAuth();
  const visibleItems = user?.role
    ? NAV_ITEMS.filter((item) => item.roles.includes(user.role!))
    : [];

  const renderNavBody = (showCloseButton: boolean) => (
    <div className="flex h-full flex-col justify-between border-r border-[#22332A] bg-[#050505] px-4 py-5">
      <div className="space-y-6">
        <div className="flex items-center justify-between gap-2">
          <CipherVaultLogo subtitle="Zero-Trust Console" />
          {showCloseButton && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close navigation"
              className="rounded-lg border border-[#22332A] p-1.5 text-[#A0A0A0] hover:border-[#00F56A]/50 hover:text-white lg:hidden"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <nav aria-label="Workspace navigation" className="space-y-1.5">
          <p className="px-2 pb-1 font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-[#A0A0A0]">
            Workspaces
          </p>
          {visibleItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={onClose}
                className={({ isActive }) =>
                  `group relative flex items-center gap-2.5 rounded-xl px-3 py-2.5 text-xs font-medium transition-all duration-200 ${
                    isActive
                      ? "border border-[#00F56A]/45 bg-[#123D2B]/55 text-[#00F56A] shadow-neon-sm"
                      : "border border-transparent text-[#A0A0A0] hover:border-[#22332A] hover:bg-[#151515] hover:text-white"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>

      <div className="rounded-2xl border border-[#22332A] bg-[#151515] p-3.5 text-[11px] text-[#A0A0A0]">
        <div className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-widest text-[#00F56A]">
          <span className="h-1.5 w-1.5 rounded-full bg-[#00F56A] shadow-neon-sm" />
          Protocol Baseline
        </div>
        <ul className="mt-2 space-y-1 font-mono text-[10px]">
          <li>
            {ECOSYSTEM_CONSTRAINTS.EXAMINATION_CENTRES} centres ·{" "}
            {ECOSYSTEM_CONSTRAINTS.TOTAL_TRUSTEES} trustees (min{" "}
            {ECOSYSTEM_CONSTRAINTS.MIN_TRUSTEE_QUORUM})
          </li>
          <li>
            {ECOSYSTEM_CONSTRAINTS.QUESTION_BANK_SIZE.toLocaleString()} Qs ·{" "}
            {ECOSYSTEM_CONSTRAINTS.TOPICS_COUNT} topics · {ECOSYSTEM_CONSTRAINTS.SETTERS_COUNT}{" "}
            setters
          </li>
          <li>
            {ECOSYSTEM_CONSTRAINTS.QUESTIONS_PER_PAPER} Qs/paper ·{" "}
            {ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES}B offline token
          </li>
        </ul>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden w-64 shrink-0 lg:block">{renderNavBody(false)}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-[#050505]/85 backdrop-blur-sm" onClick={onClose} />
          <aside className="relative z-50 w-64 max-w-[80vw]">{renderNavBody(true)}</aside>
        </div>
      )}
    </>
  );
}
