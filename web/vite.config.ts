import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: proxy API calls to a running panel (self-signed cert is expected in dev only).
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true, sourcemap: false },
  server: { fs: { allow: [".", "../docs"] }, proxy: { "/api": { target: "https://127.0.0.1:2087", secure: false } } },
});
