import type { ReactNode } from "react";
import { StatusBadge, type BadgeTone } from "./StatusBadge";

export interface DashboardCardProps {
  title: string;
  value?: string | number;
  subtitle?: string;
  badge?: { label: string; tone?: BadgeTone };
  icon?: ReactNode;
  children?: ReactNode;
}

export function DashboardCard({
  title,
  value,
  subtitle,
  badge,
  icon,
  children,
}: DashboardCardProps) {
  return (
    <div className="cv-card cv-card-interactive relative overflow-hidden p-5">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-transparent via-[#00F56A]/50 to-transparent" />
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-widest text-[#A0A0A0]">
            {icon && <span className="text-[#00F56A]">{icon}</span>}
            <span>{title}</span>
          </div>
          {value !== undefined && (
            <p className="font-mono text-2xl font-bold tracking-tight text-white">{value}</p>
          )}
          {subtitle && <p className="text-xs text-[#A0A0A0]">{subtitle}</p>}
        </div>
        {badge && <StatusBadge label={badge.label} tone={badge.tone} />}
      </div>
      {children && <div className="mt-4">{children}</div>}
    </div>
  );
}

export interface DistributionBarItem {
  label: string;
  value: number;
  max: number;
  hint?: string;
}

export function DistributionChart({ items }: { items: DistributionBarItem[] }) {
  if (items.length === 0) {
    return <p className="text-xs text-[#A0A0A0]">No distribution data available.</p>;
  }

  return (
    <div className="space-y-2.5">
      {items.map((item) => {
        const pct = item.max > 0 ? Math.min(100, Math.round((item.value / item.max) * 100)) : 0;
        return (
          <div key={item.label} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="truncate text-white">{item.label}</span>
              <span className="font-mono text-[#A0A0A0]">
                {item.value}/{item.max}
                {item.hint ? ` · ${item.hint}` : ""}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#050505] ring-1 ring-[#22332A]">
              <div
                className="h-full rounded-full bg-gradient-to-r from-[#123D2B] via-[#00C454] to-[#00F56A] transition-all duration-500"
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
