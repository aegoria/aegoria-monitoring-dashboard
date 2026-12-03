import react from "@vitejs/plugin-react-swc";
import { defineConfig, loadEnv } from "vite";

// /api is proxied to the dashboard backend, so the browser never needs cors in development
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.AEGORIA_API_TARGET || "http://127.0.0.1:3001";
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": { target, changeOrigin: true, rewrite: (path) => path.replace(/^\/api/, "") }
      }
    },
    preview: {
      port: 4173,
      proxy: {
        "/api": { target, changeOrigin: true, rewrite: (path) => path.replace(/^\/api/, "") }
      }
    }
  };
});
