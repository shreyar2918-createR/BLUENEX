import { useId } from "react";

export interface CipherVaultLogoProps {
  compact?: boolean;
  subtitle?: string;
}

export function CipherVaultLogo({ compact = false, subtitle }: CipherVaultLogoProps) {
  const glowId = useId();

  return (
    <div className="inline-flex items-center gap-2.5">
      <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#00F56A]/40 bg-[#123D2B]/45 shadow-neon-sm">
        <svg
          className="h-5 w-5"
          viewBox="0 0 36 36"
          fill="none"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id={glowId} x1="4" y1="4" x2="32" y2="32" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#00F56A" />
              <stop offset="100%" stopColor="#123D2B" />
            </linearGradient>
          </defs>
          <path
            d="M18 3L30 8.2V16.8C30 24.4 24.9 30.8 18 33C11.1 30.8 6 24.4 6 16.8V8.2L18 3Z"
            fill="#050505"
            stroke={`url(#${glowId})`}
            strokeWidth="2.2"
          />
          <circle cx="18" cy="17.5" r="4.2" stroke="#00F56A" strokeWidth="1.8" />
          <path d="M18 17.5V23.5" stroke="#00F56A" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      </div>
      <div className="leading-tight">
        <span className="block text-sm font-bold tracking-[0.16em] text-white">
          CIPHER<span className="text-[#00F56A]">VAULT</span>
        </span>
        {!compact && subtitle && (
          <span className="block text-[10px] font-medium uppercase tracking-widest text-[#A0A0A0]">
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
}
