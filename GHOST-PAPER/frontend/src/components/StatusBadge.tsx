export type BadgeTone = "neutral" | "info" | "success" | "warning" | "danger";

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: "border-[#2A332E] bg-[#1A1D1B] text-[#A0A0A0]",
  info: "border-[#00F56A]/35 bg-[#123D2B]/55 text-[#00F56A]",
  success: "border-[#00F56A]/50 bg-[#123D2B]/80 text-[#00F56A] shadow-neon-sm",
  warning: "border-amber-400/40 bg-amber-950/50 text-amber-300",
  danger: "border-rose-500/45 bg-rose-950/50 text-rose-300",
};

export interface StatusBadgeProps {
  label: string;
  tone?: BadgeTone;
}

export function StatusBadge({ label, tone = "neutral" }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold tracking-wide ${TONE_CLASSES[tone]}`}
    >
      {label}
    </span>
  );
}
