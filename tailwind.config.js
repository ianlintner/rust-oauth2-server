/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./templates/**/*.html",
    "./static/js/**/*.js",
    // Handlers emit Tailwind class strings from Rust (e.g. profile role badges,
    // login error/notice banners), so the sources need to scan .rs files too,
    // otherwise those utility classes are silently dropped from the build.
    "./crates/**/*.rs",
    "./crates/**/*.html",
  ],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        primary: {
          50:  "#eff6ff",
          100: "#dbeafe",
          200: "#bfdbfe",
          300: "#93c5fd",
          400: "#60a5fa",
          500: "#3b82f6",
          600: "#2563eb",
          700: "#1d4ed8",
          800: "#1e40af",
          900: "#1e3a8a",
          950: "#1e1b4b",
        },
        surface: {
          light: "#fafbfc",
          dark:  "#0b0f17",
          card:  "#ffffff",
          cardDark: "#10151f",
          line:  "#e2e8f0",
          lineDark: "#1e2636",
        },
      },
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          '"Segoe UI"',
          "Roboto",
          '"Helvetica Neue"',
          "Arial",
          "sans-serif",
        ],
        mono: [
          '"SFMono-Regular"',
          "Menlo",
          "Monaco",
          "Consolas",
          '"Liberation Mono"',
          '"Courier New"',
          "monospace",
        ],
      },
      boxShadow: {
        'soft':  '0 1px 2px 0 rgb(15 23 42 / 0.04), 0 1px 3px 0 rgb(15 23 42 / 0.06)',
        'ring':  '0 0 0 1px rgb(99 102 241 / 0.18), 0 8px 28px -8px rgb(99 102 241 / 0.3)',
      },
    },
  },
  plugins: [],
};
