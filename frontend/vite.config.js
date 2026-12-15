import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies the API so the browser talks to one origin (no CORS, no hard-coded URLs).
export default defineConfig({
  plugins: [react()],
  build: { rollupOptions: { output: { manualChunks: { charts: ["recharts"], vendor: ["react", "react-dom", "react-router-dom"] } } } },
  server: { port: 5173, proxy: { "/api": process.env.VITE_API_PROXY || "http://localhost:8000" } },
  // e2e/ holds Playwright specs (run with `npx playwright test`), not Vitest tests
  test: { environment: "jsdom", globals: true, setupFiles: "./src/test-setup.js", include: ["src/**/*.test.{js,jsx}"] },
});
