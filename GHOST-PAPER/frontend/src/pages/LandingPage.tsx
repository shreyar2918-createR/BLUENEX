import { useEffect, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import {
  ArrowRight,
  Cpu,
  FileSearch,
  KeyRound,
  Lock,
  ShieldCheck,
  Terminal,
  Timer,
} from "lucide-react";
import { CyberBackdrop } from "../components/CyberBackdrop";
import { AnimatedCounter, RevealSection } from "../components/MotionPrimitives";
import { Navbar } from "../components/Navbar";
import {
  CryptographicPipelineVisual,
  VaultTelemetryRing,
} from "../components/SecurityVisualizations";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { healthApi } from "../services/healthApi";
import { ECOSYSTEM_CONSTRAINTS, type HealthResponse } from "../types/api";
import { ROLE_HOME_ROUTES, ROLE_LABELS, USER_ROLES, type UserRole } from "../types/roles";

const ROLE_DETAILS: Record<
  UserRole,
  { scope: string; route: string; summary: string }
> = {
  [USER_ROLES.SUPER_ADMIN]: {
    scope: "Dual-Admin Slot 1 & 2 · RBAC & Security",
    route: "/controller",
    summary:
      "Independent two-admin registration approval, role claim governance, exam lifecycle orchestration, stage API key rotation, and live security status matrix.",
  },
  [USER_ROLES.QUESTION_SETTER]: {
    scope: "Constrained 90-Q Engine · T5 ML & Watermarks",
    route: "/setter",
    summary:
      "Inspect all 33 archive sets, run T5 question stem generation, generate strict 10-topic × 9 balanced papers, embed centre watermarks, and view confidential answer keys.",
  },
  [USER_ROLES.TRUSTEE]: {
    scope: "3-of-5 Quorum Vault · Zero Plaintext Exposure",
    route: "/trustee",
    summary:
      "Review sealed paper metadata and SHA-256 digests, cast immutable trustee approval/hold votes, and authorize release once 3 distinct trustees approve.",
  },
  [USER_ROLES.EXAMINATION_CENTRE]: {
    scope: "Centre-Scoped Download · Ed25519 <= 200B Verify",
    route: "/centre",
    summary:
      "Access centre-bound schedules, download watermarked student papers inside active time-lock windows, and verify compact signed offline release payloads.",
  },
  [USER_ROLES.INVESTIGATION_TEAM]: {
    scope: "30k Bank Leakage Forensics · Human Gate",
    route: "/investigation",
    summary:
      "Trace suspected leak files and zero-width Unicode watermarks, run 90-question vs 30k bank similarity breakdowns, and export investigative Markdown reports.",
  },
};

export function LandingPage() {
  const { user, loading, isConfigured } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [selectedRole, setSelectedRole] = useState<UserRole>(USER_ROLES.SUPER_ADMIN);

  useEffect(() => {
    let active = true;
    healthApi
      .check()
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch(() => {
        if (active) setHealth(null);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return null;
  }

  if (user?.role) {
    return <Navigate to={ROLE_HOME_ROUTES[user.role]} replace />;
  }

  const activeRoleMeta = ROLE_DETAILS[selectedRole];

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-[#050505] text-white">
      <CyberBackdrop />
      <div className="relative z-10 flex min-h-screen flex-col">
        <Navbar />

        <main className="cv-page-enter flex-1">
          {/* HERO SECTION */}
          <section className="mx-auto grid max-w-6xl gap-10 px-4 pb-16 pt-12 sm:px-6 lg:grid-cols-12 lg:items-center lg:py-20">
            <div className="space-y-6 lg:col-span-7">
              <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[#00F56A]/35 bg-[#123D2B]/40 px-3.5 py-1.5 text-[11px] font-medium text-[#00F56A]">
                <span className="h-2 w-2 rounded-full bg-[#00F56A] shadow-neon-sm" />
                <span>CIPHERVAULT PROTOCOL · ZERO-TRUST EXAM SECURITY</span>
                {health ? (
                  <StatusBadge label={`API ${health.status.toUpperCase()}`} tone="success" />
                ) : (
                  <StatusBadge label="API STANDBY" tone="warning" />
                )}
              </div>

              <h1 className="text-4xl font-bold leading-[1.06] tracking-tight text-white sm:text-5xl lg:text-6xl">
                ZERO-TRUST{" "}
                <span className="bg-gradient-to-r from-[#00F56A] via-[#7bffb0] to-[#00F56A] bg-clip-text text-transparent">
                  EXAMINATION
                </span>{" "}
                CRYPTOGRAPHY.
              </h1>

              <p className="max-w-xl text-sm leading-relaxed text-[#A0A0A0] sm:text-base">
                Dual-Admin key governance, AES-256-GCM split storage, 3-of-5 Shamir trustee
                quorum, signed 200-byte offline bundles, and 30,000-question AI leakage forensics —
                enforced exclusively on the FastAPI security boundary.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link to="/login" className="cv-btn-primary px-6 py-3 text-xs sm:text-sm">
                  <span>Enter Workspace</span>
                  <ArrowRight className="h-4 w-4" />
                </Link>
                <Link
                  to="/super-admin"
                  className="cv-btn-secondary border-[#00F56A]/45 px-5 py-3 text-xs text-[#00F56A] sm:text-sm"
                >
                  <Terminal className="h-4 w-4" />
                  <span>Dual Super Admin Portal</span>
                </Link>
                <Link
                  to="/register"
                  className="cv-btn-secondary px-5 py-3 text-xs sm:text-sm"
                >
                  <span>Request Role Access</span>
                </Link>
              </div>

              <div className="flex flex-wrap items-center gap-4 pt-2 font-mono text-[11px] text-[#A0A0A0]">
                <span>Firebase SDK: {isConfigured ? "CONFIGURED" : "BACKEND SESSION MODE"}</span>
                <span>·</span>
                <span>Session Ceiling: 10m Hard Cap</span>
                <span>·</span>
                <span>RBAC: 5 Server-Enforced Roles</span>
              </div>
            </div>

            {/* ANIMATED NEON-GREEN CIRCULAR VAULT HALO VISUALIZATION */}
            <div className="relative flex items-center justify-center lg:col-span-5">
              <div className="relative flex h-80 w-80 items-center justify-center sm:h-96 sm:w-96">
                <div className="cv-radial-glow cv-pulse-ring absolute inset-0 rounded-full" />
                <div className="cv-orbit-slow absolute inset-3 rounded-full border border-dashed border-[#00F56A]/35" />
                <div className="cv-orbit-reverse absolute inset-10 rounded-full border border-[#00F56A]/25">
                  <span className="absolute -top-1.5 left-1/2 h-3 w-3 -translate-x-1/2 rounded-full bg-[#00F56A] shadow-neon" />
                </div>
                <div className="absolute inset-16 rounded-full border border-[#123D2B] bg-[#050505]/90 shadow-neon" />

                <div className="relative z-10 flex flex-col items-center text-center">
                  <div className="flex h-16 w-16 items-center justify-center rounded-2xl border border-[#00F56A]/60 bg-[#123D2B]/50 text-[#00F56A] shadow-neon">
                    <ShieldCheck className="h-8 w-8" />
                  </div>
                  <p className="mt-3 font-mono text-xs font-bold tracking-[0.22em] text-[#00F56A]">
                    AES-256-GCM
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-white">
                    DUAL-BOSS + ED25519
                  </p>
                  <div className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-[#22332A] bg-[#151515] px-3 py-1 font-mono text-[10px] text-[#A0A0A0]">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#00F56A]" />
                    3-OF-5 SHAMIR QUORUM
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* ANIMATED PROTOCOL METRICS */}
          <section className="border-y border-[#22332A] bg-[#151515]/55 py-8 backdrop-blur-md">
            <div className="mx-auto grid max-w-6xl gap-6 px-4 sm:grid-cols-2 sm:px-6 lg:grid-cols-5">
              {[
                { label: "Cipher Standard", value: 256, suffix: "-BIT", note: "AES-GCM + HKDF-SHA256" },
                { label: "Paper Structure", value: 90, suffix: " Qs", note: "10 Topics × 3 Difficulties" },
                { label: "Exam Centres", value: ECOSYSTEM_CONSTRAINTS.EXAMINATION_CENTRES, suffix: "+", note: "Centre-Bound Watermarks" },
                { label: "Offline Payload Cap", value: ECOSYSTEM_CONSTRAINTS.MAX_OFFLINE_SIGNED_PAYLOAD_BYTES, suffix: "B", note: "Ed25519 Anti-Replay" },
                { label: "Max Session TTL", value: 10, suffix: " MIN", note: "Server-Revocable Token" },
              ].map((stat) => (
                <div key={stat.label} className="space-y-1">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-[#A0A0A0]">
                    {stat.label}
                  </p>
                  <p className="font-mono text-2xl font-bold text-[#00F56A] sm:text-3xl">
                    <AnimatedCounter target={stat.value} suffix={stat.suffix} />
                  </p>
                  <p className="text-[11px] text-[#A0A0A0]">{stat.note}</p>
                </div>
              ))}
            </div>
          </section>

          {/* ASYMMETRIC BENTO FEATURE ARCHITECTURE */}
          <section id="architecture" className="mx-auto max-w-6xl space-y-8 px-4 py-16 sm:px-6">
            <RevealSection>
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <p className="font-mono text-[11px] font-bold uppercase tracking-[0.24em] text-[#00F56A]">
                    DEFENSE IN DEPTH
                  </p>
                  <h2 className="mt-1 text-2xl font-bold text-white sm:text-3xl">
                    Asymmetric Cryptographic &amp; Forensic Architecture
                  </h2>
                </div>
                <p className="max-w-md text-xs leading-relaxed text-[#A0A0A0]">
                  Every workflow enforces backend key separation — answer keys, AES DEKs, and Dual-Boss shares never reach client bundles.
                </p>
              </div>
            </RevealSection>

            <RevealSection delayMs={60}>
              <div className="grid gap-5 lg:grid-cols-12">
                <div className="lg:col-span-8">
                  <CryptographicPipelineVisual apiOnline={Boolean(health)} />
                </div>

                <div className="grid gap-4 lg:col-span-4">
                  <VaultTelemetryRing
                    label="Quorum Consensus"
                    valueText="3 / 5"
                    subtitle="Minimum independent trustees required before any paper can decrypt or release."
                    percentage={60}
                  />
                  <div className="cv-card cv-card-interactive p-5">
                    <div className="flex items-center gap-2 text-[#00F56A]">
                      <Timer className="h-4 w-4" />
                      <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                        Hard 10-Minute Zero-Trust Sessions
                      </h3>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-[#A0A0A0]">
                      Sessions automatically expire after 600 seconds on both backend and UI countdown,
                      blocking replayed tokens immediately on logout or timeout.
                    </p>
                  </div>
                </div>
              </div>
            </RevealSection>

            {/* SECONDARY ASYMMETRIC FEATURE CARDS */}
            <RevealSection delayMs={120}>
              <div id="security-layers" className="grid gap-5 md:grid-cols-3">
                <div className="cv-card cv-card-interactive p-5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/45 text-[#00F56A]">
                    <KeyRound className="h-4 w-4" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-white">
                    Dual-Admin &amp; Split Key Vault
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
                    Two isolated Super Administrators verify registrations 2-of-2 with salted{" "}
                    <code>scrypt</code> codes strictly separated from Dual-Boss XOR key shares.
                  </p>
                </div>

                <div className="cv-card cv-card-interactive p-5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/45 text-[#00F56A]">
                    <Cpu className="h-4 w-4" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-white">
                    Constrained ML &amp; 33-Set Engine
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
                    Integrates <code>T5BaseQuestionGeneration</code> sentinel prompting and strict
                    90-question constrained generation with confidential answer-key RBAC.
                  </p>
                </div>

                <div className="cv-card cv-card-interactive p-5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/45 text-[#00F56A]">
                    <FileSearch className="h-4 w-4" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-white">
                    30k Bank Leakage Forensics
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
                    Inverted-index cosine &amp; bigram detector classifies Exact, Near-Duplicate, and
                    Semantic similarity separately alongside zero-width watermark attribution.
                  </p>
                </div>
              </div>
            </RevealSection>
          </section>

          {/* INTERACTIVE 5-ROLE ECOSYSTEM SECTION */}
          <section id="roles" className="mx-auto max-w-6xl px-4 pb-20 sm:px-6">
            <RevealSection>
              <div className="cv-card overflow-hidden p-6 sm:p-8">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#22332A] pb-5">
                  <div>
                    <p className="font-mono text-[11px] font-bold uppercase tracking-[0.24em] text-[#00F56A]">
                      ROLE-BASED WORKSPACES
                    </p>
                    <h2 className="mt-1 text-xl font-bold text-white sm:text-2xl">
                      Five Isolated Security Workspaces
                    </h2>
                  </div>
                  <Link to="/login" className="cv-btn-primary">
                    <Lock className="h-3.5 w-3.5" />
                    <span>Sign In to Assigned Role</span>
                  </Link>
                </div>

                <div className="mt-6 grid gap-6 lg:grid-cols-12">
                  <div className="flex flex-col gap-2 lg:col-span-5">
                    {Object.values(USER_ROLES).map((role) => {
                      const active = selectedRole === role;
                      return (
                        <button
                          key={role}
                          type="button"
                          onClick={() => setSelectedRole(role)}
                          className={`flex items-center justify-between rounded-xl border px-4 py-3 text-left transition-all ${
                            active
                              ? "border-[#00F56A]/60 bg-[#123D2B]/55 text-white shadow-neon-sm"
                              : "border-[#22332A] bg-[#050505]/70 text-[#A0A0A0] hover:border-[#00F56A]/35 hover:text-white"
                          }`}
                        >
                          <span className="text-xs font-semibold">{ROLE_LABELS[role]}</span>
                          <code className="font-mono text-[10px] text-[#00F56A]">{role}</code>
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex flex-col justify-between rounded-2xl border border-[#22332A] bg-[#050505]/95 p-6 lg:col-span-7">
                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <StatusBadge label={activeRoleMeta.scope} tone="success" />
                        <code className="font-mono text-xs text-[#00F56A]">
                          {activeRoleMeta.route}
                        </code>
                      </div>
                      <h3 className="mt-4 text-lg font-bold text-white">
                        {ROLE_LABELS[selectedRole]}
                      </h3>
                      <p className="mt-2 text-xs leading-relaxed text-[#A0A0A0] sm:text-sm">
                        {activeRoleMeta.summary}
                      </p>
                    </div>
                    <div className="mt-6 flex flex-wrap gap-3 border-t border-[#22332A] pt-4">
                      <Link
                        to={selectedRole === USER_ROLES.SUPER_ADMIN ? "/super-admin" : "/login"}
                        className="cv-btn-primary px-4 py-2"
                      >
                        <span>
                          {selectedRole === USER_ROLES.SUPER_ADMIN
                            ? "Open Super Admin Portal"
                            : "Authenticate Workspace"}
                        </span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                      {selectedRole !== USER_ROLES.SUPER_ADMIN && (
                        <Link to="/register" className="cv-btn-secondary px-4 py-2">
                          Request Role Onboarding
                        </Link>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </RevealSection>
          </section>
        </main>

        <footer className="border-t border-[#22332A] bg-[#050505]/90 px-4 py-8 sm:px-6">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 text-xs text-[#A0A0A0]">
            <div>
              <p className="font-mono font-bold tracking-[0.2em] text-white">
                CIPHER<span className="text-[#00F56A]">VAULT</span>
              </p>
              <p className="mt-1 text-[11px]">
                Zero-Trust Examination Cryptography · Dual-Admin · 3-of-5 Quorum · Forensic Leakage Engine
              </p>
            </div>
            <div className="flex flex-wrap gap-4 font-mono text-[11px]">
              <Link to="/login" className="hover:text-[#00F56A]">
                /login
              </Link>
              <Link to="/register" className="hover:text-[#00F56A]">
                /register
              </Link>
              <Link to="/super-admin" className="hover:text-[#00F56A]">
                /super-admin
              </Link>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
