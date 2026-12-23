/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#09090B',
        panel: '#101012',
        panel2: '#131316',
        hairline: '#27272A',
        mut: '#A1A1AA',
        dim: '#71717A',
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-system', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 0 1px rgba(16,185,129,0.15), 0 0 40px rgba(16,185,129,0.06)',
      },
    },
  },
  plugins: [],
}
