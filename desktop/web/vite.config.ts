import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        onlyExplicitManualChunks: true,
        manualChunks(id) {
          // Keep both dictionaries available for instant language switches.
          if (/\/src\/lib\/i18n\/(en|ko)\.ts$/.test(id)) return "locales";
          // Keep shared UI dependencies cacheable across independently loaded views.
          if (id.includes("commonjsHelpers") || /\/node_modules\/(react|react-dom|scheduler)\//.test(id)) return "react";
          if (id.includes("/node_modules/lucide-react/")) return "icons";
          if (/\/node_modules\/(@radix-ui|@floating-ui)\//.test(id)) return "primitives";
        },
      },
    },
  },
  clearScreen: false,
  server: {
    port: 5273,
    strictPort: true,
  },
});
