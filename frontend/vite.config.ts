import path from "path"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

const proxyTarget = process.env.SCAGENT_API_PROXY_TARGET || "http://localhost:8080"

export default defineConfig({
  base: "/",
  plugins: [react()],
  server: {
    host: "0.0.0.0",
    port: 3000,
    proxy: {
      "/api": {
        target: proxyTarget,
        changeOrigin: true,
      },
      "/healthz": {
        target: proxyTarget,
        changeOrigin: true,
      },
    },
  },
  resolve: {
    alias: {
      // 修复 rc-field-form 对共享空 errors / warnings 数组的循环引用误报。
      "rc-util/es/isEqual": path.resolve(__dirname, "./src/lib/isEqual.ts"),
      "@": path.resolve(__dirname, "./src"),
    },
  },
})
