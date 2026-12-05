/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        // validated ordinal risk ramp (dataviz validator: monotone L, single hue, light end >= 2:1)
        band: { critical: "#7f1d1d", high: "#b42318", medium: "#e0473a", low: "#f08c7c" },
        ink: { DEFAULT: "#191919", muted: "#666666" },
        plane: "#f9f9f9",
      },
      fontFamily: { sans: ["system-ui", "-apple-system", "Segoe UI", "sans-serif"] },
    },
  },
  plugins: [],
};
