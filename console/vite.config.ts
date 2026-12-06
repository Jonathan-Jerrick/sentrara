import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    // Proxying keeps the console and the API on one origin during development,
    // which is how they are served once deployed. CORS never enters the
    // picture in either case, and the session cookie behaves the same way.
    proxy: {
      '/api': { target: 'http://127.0.0.1:8080', changeOrigin: true },
      '/v1': { target: 'http://127.0.0.1:8080', changeOrigin: true },
    },
  },
  build: {
    // Copied into the Caddy image at build time and served from /srv there.
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: true,
  },
})
