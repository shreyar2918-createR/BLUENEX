/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Space Grotesk"', "Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        vault: {
          bg: "#050505",
          surface: "#151515",
          elevated: "#1A1D1B",
          neon: "#00F56A",
          deep: "#123D2B",
          muted: "#A0A0A0",
          border: "#22332A",
        },
        navy: {
          950: "#050505",
          900: "#0E0F0E",
          850: "#151515",
          800: "#1C2420",
          700: "#223A2E",
          600: "#123D2B",
        },
      },
      boxShadow: {
        "neon-sm": "0 0 14px rgba(0, 245, 106, 0.22)",
        neon: "0 0 28px rgba(0, 245, 106, 0.34), 0 0 60px rgba(18, 61, 43, 0.45)",
        "neon-lg": "0 0 42px rgba(0, 245, 106, 0.48), 0 0 90px rgba(18, 61, 43, 0.55)",
      },
    },
  },
  plugins: [],
};
