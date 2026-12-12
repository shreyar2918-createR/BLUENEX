export function CyberBackdrop({ subtle = false }: { subtle?: boolean }) {
  const particles = [
    { top: "14%", left: "12%", delay: "0s", size: "h-1.5 w-1.5" },
    { top: "28%", left: "78%", delay: "1.4s", size: "h-1 w-1" },
    { top: "54%", left: "18%", delay: "2.6s", size: "h-1 w-1" },
    { top: "68%", left: "84%", delay: "0.8s", size: "h-1.5 w-1.5" },
    { top: "82%", left: "34%", delay: "3.1s", size: "h-1 w-1" },
  ];

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#050505]">
      <div
        className={`cv-grid-bg cv-grid-animate absolute inset-0 ${subtle ? "opacity-45" : "opacity-80"}`}
      />
      <div
        className={`cv-radial-glow absolute -top-48 left-1/2 h-[540px] w-[760px] -translate-x-1/2 rounded-full blur-3xl ${
          subtle ? "opacity-35" : "opacity-75"
        }`}
      />
      {!subtle && (
        <div className="absolute -bottom-56 right-[-10%] h-[420px] w-[520px] rounded-full bg-[#123D2B]/35 blur-3xl" />
      )}
      {particles.map((p, idx) => (
        <span
          key={idx}
          style={{ top: p.top, left: p.left, animationDelay: p.delay }}
          className={`cv-float absolute rounded-full bg-[#00F56A] shadow-neon-sm ${p.size} ${
            subtle ? "opacity-25" : "opacity-60"
          }`}
        />
      ))}
    </div>
  );
}
