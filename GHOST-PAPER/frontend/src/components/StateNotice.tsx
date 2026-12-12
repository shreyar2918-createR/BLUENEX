import { AlertCircle, CheckCircle2, Info, Loader2, Wrench, X } from "lucide-react";

export function LoadingState({ message = "Loading data..." }: { message?: string }) {
  return (
    <div className="flex items-center gap-3 rounded-2xl border border-[#22332A] bg-[#151515]/90 p-4 text-xs text-[#A0A0A0]">
      <Loader2 className="h-4 w-4 animate-spin text-[#00F56A]" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="rounded-2xl border border-dashed border-[#22332A] bg-[#151515]/70 p-6 text-center">
      <p className="text-sm font-medium text-white">{title}</p>
      <p className="mt-1 text-xs text-[#A0A0A0]">{description}</p>
    </div>
  );
}

export function ErrorState({
  title = "Operation Error",
  message,
  variant = "error",
}: {
  title?: string;
  message: string;
  variant?: "error" | "warning";
}) {
  const isWarning = variant === "warning";
  return (
    <div
      role="alert"
      className={`flex items-start gap-2.5 rounded-2xl border p-4 text-xs ${
        isWarning
          ? "border-amber-400/40 bg-amber-950/35 text-amber-200"
          : "border-rose-500/45 bg-rose-950/35 text-rose-200"
      }`}
    >
      {isWarning ? (
        <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
      ) : (
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
      )}
      <div>
        <p className="font-semibold">{title}</p>
        <p className="mt-0.5 leading-relaxed opacity-90">{message}</p>
      </div>
    </div>
  );
}

export interface NotificationItem {
  id: string;
  tone: "info" | "success" | "warning" | "error";
  title: string;
  message: string;
}

export function NotificationBanner({
  item,
  onDismiss,
}: {
  item: NotificationItem;
  onDismiss?: (id: string) => void;
}) {
  const styles: Record<NotificationItem["tone"], string> = {
    info: "border-[#00F56A]/35 bg-[#123D2B]/40 text-white",
    success: "border-[#00F56A]/55 bg-[#123D2B]/65 text-white shadow-neon-sm",
    warning: "border-amber-400/45 bg-amber-950/40 text-amber-100",
    error: "border-rose-500/50 bg-rose-950/40 text-rose-100",
  };

  const icon =
    item.tone === "success" ? (
      <CheckCircle2 className="h-4 w-4 shrink-0 text-[#00F56A]" />
    ) : item.tone === "warning" ? (
      <Wrench className="h-4 w-4 shrink-0 text-amber-400" />
    ) : item.tone === "error" ? (
      <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
    ) : (
      <Info className="h-4 w-4 shrink-0 text-[#00F56A]" />
    );

  return (
    <div
      className={`flex items-start justify-between gap-3 rounded-2xl border p-3.5 text-xs ${styles[item.tone]}`}
    >
      <div className="flex items-start gap-2.5">
        <div className="mt-0.5">{icon}</div>
        <div>
          <p className="font-semibold text-white">{item.title}</p>
          <p className="mt-0.5 text-[#A0A0A0] opacity-95">{item.message}</p>
        </div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={() => onDismiss(item.id)}
          aria-label="Dismiss notification"
          className="rounded-lg p-1 text-[#A0A0A0] hover:bg-white/10 hover:text-white"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}
