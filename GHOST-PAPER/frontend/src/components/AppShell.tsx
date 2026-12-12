import { useState, type ReactNode } from "react";
import { CyberBackdrop } from "./CyberBackdrop";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

export interface AppShellProps {
  title: string;
  children: ReactNode;
}

export function AppShell({ title, children }: AppShellProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="relative flex min-h-screen bg-[#050505] text-white">
      <CyberBackdrop subtle />
      <div className="relative z-10 flex w-full">
        <Sidebar mobileOpen={mobileOpen} onClose={() => setMobileOpen(false)} />
        <div className="flex min-w-0 flex-1 flex-col">
          <Header title={title} onOpenMenu={() => setMobileOpen(true)} />
          <main className="cv-page-enter mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
            {children}
          </main>
          <footer className="border-t border-[#22332A] bg-[#050505]/80 px-4 py-3 text-center font-mono text-[11px] text-[#A0A0A0] sm:px-6">
            CIPHERVAULT &middot; AES-256-GCM Paper Vault, Dual-Admin Governance &amp; AI Leak Forensics
          </footer>
        </div>
      </div>
    </div>
  );
}
