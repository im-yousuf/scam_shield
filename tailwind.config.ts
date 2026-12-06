import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#05070d",
          900: "#0a0e17",
          850: "#0f1520",
          800: "#141b28",
          700: "#1d2635",
        },
        signal: {
          safe: "#2ee6a8",
          warn: "#f5b942",
          danger: "#ff5c72",
          info: "#5cc8ff",
        },
      },
      fontFamily: {
        sans: [
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        mono: ["ui-monospace", "SFMono-Regular", "Cascadia Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        glow: "0 0 0 1px rgba(92,200,255,0.14), 0 24px 60px -20px rgba(0,0,0,0.9)",
      },
    },
  },
  plugins: [],
};

export default config;
