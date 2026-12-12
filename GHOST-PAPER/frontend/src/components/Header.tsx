import { useEffect, useState } from "react";
import { LogOut, Menu } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { healthApi } from "../services/healthApi";
import type { HealthResponse } from "../types/api";
import { ROLE_LABELS } from "../types/roles";
import { StatusBadge } from "./StatusBadge";

export interface HeaderProps {
  title: string;
  onOpenMenu: () => void;
}

export function Header({ title, onOpenMenu }: HeaderProps) {
  const { user, signOut, sessionRemainingSeconds } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [backendOffline, setBackendOffline] = useState(false);

  const formattedRemaining =
    typeof sessionRemainingSeconds === "number"
      ? `${String(Math.floor(sessionRemainingSeconds / 60)).padStart(2, "0")}:${String(
          sessionRemainingSeconds % 60
        ).padStart(2, "0")}`
      : null;

  useEffect(() => {
    let active = true;
    healthApi
      .check()
      .then((res) => {
        if (active) {
          setHealth(res);
          setBackendOffline(false);
        }
      })
      .catch(() => {
        if (active) {
          setBackendOffline(true);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <header className="sticky top-0 z-30 border-b border-[#22332A] bg-[#050505]/90 px-4 py-3 backdrop-blur-xl sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onOpenMenu}
            aria-label="Open navigation"
            className="rounded-xl border border-[#22332A] bg-[#151515] p-2 text-[#A0A0A0] hover:border-[#00F56A]/50 hover:text-white lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>
          <div>
            <p className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-[#00F56A]">
              CIPHERVAULT
            </p>
            <h1 className="text-sm font-semibold text-white sm:text-base">{title}</h1>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {health ? (
            <StatusBadge
              label={`API ${health.status.toUpperCase()} · ${health.environment}`}
              tone="success"
            />
          ) : backendOffline ? (
            <StatusBadge label="API Unreachable" tone="warning" />
          ) : (
            <StatusBadge label="API Checking..." tone="neutral" />
          )}

          {user?.role && (
            <StatusBadge
              label={
                user.adminSlot ? `${ROLE_LABELS[user.role]} #${user.adminSlot}` : ROLE_LABELS[user.role]
              }
              tone="info"
            />
          )}

          {formattedRemaining && (
            <StatusBadge label={`Session ${formattedRemaining}`} tone="warning" />
          )}

          {user && (
            <>
              <span className="hidden font-mono text-[11px] text-[#A0A0A0] md:inline">
                {user.email ?? user.uid}
              </span>
              <button
                type="button"
                onClick={() => void signOut()}
                className="cv-btn-secondary px-3 py-1.5"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>Sign out</span>
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
