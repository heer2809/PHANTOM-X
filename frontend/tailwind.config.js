/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: "#070b14",
          card: "#0d1527",
          cardLight: "#131f38",
          border: "#1e293b",
          borderGlow: "#00f0ff33",
          neonCyan: "#00f0ff",
          neonGreen: "#00ff88",
          neonBlue: "#3b82f6",
          neonPurple: "#a855f7",
          neonOrange: "#f97316",
          neonRed: "#ef4444",
          textMain: "#f1f5f9",
          textMuted: "#94a3b8",
        }
      },
      boxShadow: {
        'glow-cyan': '0 0 15px -3px rgba(0, 240, 255, 0.25)',
        'glow-green': '0 0 15px -3px rgba(0, 255, 136, 0.25)',
        'glow-red': '0 0 15px -3px rgba(239, 68, 68, 0.25)',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Courier New', 'monospace'],
      }
    },
  },
  plugins: [],
}
