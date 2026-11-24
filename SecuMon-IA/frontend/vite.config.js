import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// En developpement (npm run dev), les appels /api sont relayes vers le serveur Python.
export default defineConfig({
  plugins: [react()],
  server: { host: true, port: 5173, proxy: { "/api": "http://127.0.0.1:8000" } },
  build: { outDir: "dist", sourcemap: false },
});
