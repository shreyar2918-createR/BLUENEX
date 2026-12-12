import {
  Cpu,
  Database,
  FileSearch,
  KeyRound,
  Lock,
  Radio,
  ShieldCheck,
  Users,
} from "lucide-react";
import type { SecurityConfigState, SecurityStatusMap } from "../types/api";
import { StatusBadge, type BadgeTone } from "./StatusBadge";

function stateTone(state?: SecurityConfigState): BadgeTone {
  switch (state) {
    case "CONFIGURED":
      return "success";
    case "INVALID":
    case "CONNECTION FAILED":
      return "danger";
    case "NOT CONFIGURED":
      return "warning";
    case "NOT REQUIRED":
    default:
      return "neutral";
  }
}

export interface VaultTelemetryRingProps {
  label: string;
  valueText: string;
  subtitle: string;
  percentage: number;
  tone?: "neon" | "warning" | "danger";
}

export function VaultTelemetryRing({
  label,
  valueText,
  subtitle,
  percentage,
  tone = "neon",
}: VaultTelemetryRingProps) {
  const clamped = Math.max(0, Math.min(100, percentage));
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    tone === "danger" ? "#fb7185" : tone === "warning" ? "#fbbf24" : "#00F56A";

  return (
    <div className="cv-card cv-card-interactive flex items-center gap-4 p-4">
      <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
        <svg className="h-24 w-24 -rotate-90" viewBox="0 0 90 90" aria-hidden="true">
          <circle
            cx="45"
            cy="45"
            r={radius}
            stroke="#123D2B"
            strokeOpacity="0.45"
            strokeWidth="7"
            fill="none"
          />
          <circle
            cx="45"
            cy="45"
            r={radius}
            stroke={strokeColor}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            fill="none"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute text-center">
          <span className="font-mono text-sm font-bold text-white">{valueText}</span>
        </div>
      </div>
      <div className="min-w-0">
        <p className="text-[11px] font-semibold uppercase tracking-widest text-[#A0A0A0]">{label}</p>
        <p className="mt-1 text-xs leading-relaxed text-white">{subtitle}</p>
      </div>
    </div>
  );
}

export interface CryptographicPipelineVisualProps {
  securityStatus?: SecurityStatusMap | null;
  apiOnline?: boolean;
  quorumText?: string;
}

export function CryptographicPipelineVisual({
  securityStatus,
  apiOnline,
  quorumText = "3 of 5 Trustees",
}: CryptographicPipelineVisualProps) {
  const nodes = [
    {
      title: "ML Paper & Validator",
      detail: "T5 Sentinel + 90-Q Constraints",
      status: securityStatus
        ? securityStatus.HF_TOKEN === "CONFIGURED"
          ? "Token Ready"
          : "Rule-Gated Standby"
        : "90 Qs · 10 Topics",
      icon: Cpu,
      active: true,
    },
    {
      title: "Dual-Boss Auth",
      detail: "2-of-2 Super Admins + Separate XOR",
      status: securityStatus
        ? `${securityStatus.BOSS_1_CODE ?? "UNKNOWN"} / ${securityStatus.BOSS_2_CODE ?? "UNKNOWN"}`
        : "XOR + Salted Scrypt",
      icon: KeyRound,
      active:
        !securityStatus ||
        (securityStatus.BOSS_1_CODE === "CONFIGURED" &&
          securityStatus.BOSS_2_CODE === "CONFIGURED"),
    },
    {
      title: "AES-256-GCM + Split",
      detail: "HKDF-SHA256 + Binary Decoy Shards",
      status: securityStatus ? securityStatus.MASTER_KEK_SECRET ?? "CHECKING" : "AEAD + Shamir GF(256)",
      icon: Lock,
      active: !securityStatus || securityStatus.MASTER_KEK_SECRET === "CONFIGURED",
    },
    {
      title: "Quorum & Offline Release",
      detail: `${quorumText} · Ed25519 <= 200B`,
      status: apiOnline === false ? "API Offline" : "Time-Lock & Nonce Guard",
      icon: ShieldCheck,
      active: apiOnline !== false,
    },
    {
      title: "AI Leakage Forensics",
      detail: "30k Bank Inverted Index + Watermark",
      status: "Exact / Near-Dup / Semantic",
      icon: FileSearch,
      active: true,
    },
    {
      title: "Audit Trail & Vault",
      detail: "Hash-Chained SQLite WAL + Firestore",
      status: securityStatus ? securityStatus.FIREBASE_PROJECT_ID ?? "SQLite WAL" : "SHA-256 Chain",
      icon: Database,
      active: !securityStatus || securityStatus.SESSION_SECRET === "CONFIGURED",
    },
  ];

  return (
    <div className="cv-card relative overflow-hidden p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Radio className="h-4 w-4 text-[#00F56A]" />
          <h3 className="text-xs font-bold uppercase tracking-widest text-white">
            Zero-Trust Cryptographic Pipeline
          </h3>
        </div>
        <StatusBadge
          label={apiOnline === false ? "Telemetry Offline" : "Backend Authoritative"}
          tone={apiOnline === false ? "warning" : "success"}
        />
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {nodes.map((node, index) => {
          const Icon = node.icon;
          return (
            <div
              key={node.title}
              className="group relative rounded-xl border border-[#22332A] bg-[#050505]/90 p-3.5 transition-all duration-200 hover:border-[#00F56A]/60"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#123D2B] bg-[#123D2B]/40 text-[#00F56A]">
                  <Icon className="h-4 w-4" />
                </div>
                <span className="font-mono text-[10px] text-[#A0A0A0]">0{index + 1}</span>
              </div>
              <p className="mt-2.5 text-xs font-semibold text-white">{node.title}</p>
              <p className="mt-0.5 text-[11px] text-[#A0A0A0]">{node.detail}</p>
              <div className="mt-2.5 flex items-center gap-1.5 font-mono text-[10px] text-[#00F56A]">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    node.active ? "bg-[#00F56A] shadow-neon-sm" : "bg-amber-400"
                  }`}
                />
                <span className="truncate">{node.status}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function DualBossAuthMatrix({
  statuses,
  loading,
  error,
}: {
  statuses: SecurityStatusMap | null;
  loading: boolean;
  error: string | null;
}) {
  const orderedKeys = [
    "SUPER_ADMIN_1_ACCOUNT",
    "SUPER_ADMIN_1_CODE",
    "SUPER_ADMIN_2_ACCOUNT",
    "SUPER_ADMIN_2_CODE",
    "BOSS_1_CODE",
    "BOSS_2_CODE",
    "SESSION_SECRET",
    "MASTER_KEK_SECRET",
    "DUAL_BOSS_API_KEY",
    "SPLIT_STORE_API_KEY",
    "COMBINE_API_KEY",
    "VERIFY_API_KEY",
    "FIREBASE_PROJECT_ID",
    "FIREBASE_CREDENTIALS_PATH",
    "FIREBASE_ADMIN_SDK",
    "HF_TOKEN",
  ];

  return (
    <div className="cv-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4 text-[#00F56A]" />
          <div>
            <h3 className="text-sm font-semibold text-white">
              Live Security &amp; Key Verification Matrix
            </h3>
            <p className="text-[11px] text-[#A0A0A0]">
              Backed by <code>GET /api/v1/admin/security-status</code> (statuses only; zero secrets exposed).
            </p>
          </div>
        </div>
        {loading && <StatusBadge label="Probing Status..." tone="info" />}
      </div>

      {error && (
        <p className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-xs text-amber-200">
          {error}
        </p>
      )}

      {statuses && (
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {orderedKeys
            .filter((k) => k in statuses)
            .map((key) => (
              <div
                key={key}
                className="flex items-center justify-between gap-2 rounded-xl border border-[#22332A] bg-[#050505]/90 px-3 py-2.5"
              >
                <code className="truncate text-[11px] text-[#A0A0A0]">{key}</code>
                <StatusBadge label={statuses[key]} tone={stateTone(statuses[key])} />
              </div>
            ))}
        </div>
      )}
    </div>
  );
}
