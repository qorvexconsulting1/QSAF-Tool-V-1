/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      colors: {
        critical: { DEFAULT: '#dc2626', bg: '#fef2f2', border: '#fca5a5' },
        high:     { DEFAULT: '#ea580c', bg: '#fff7ed', border: '#fdba74' },
        medium:   { DEFAULT: '#ca8a04', bg: '#fefce8', border: '#fde047' },
        low:      { DEFAULT: '#2563eb', bg: '#eff6ff', border: '#93c5fd' },
        info:     { DEFAULT: '#6b7280', bg: '#f9fafb', border: '#d1d5db' },
        none:     { DEFAULT: '#16a34a', bg: '#f0fdf4', border: '#86efac' },
      },
    },
  },
  plugins: [],
  safelist: [
    { pattern: /^(bg|text|border)-(critical|high|medium|low|info|none)/ },
  ],
}
