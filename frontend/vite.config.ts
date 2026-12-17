import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In dev, /api goes to the Go server, so the browser sees ONE origin
// (no CORS) and the API address lives in exactly one place.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://localhost:8080" } },
});
