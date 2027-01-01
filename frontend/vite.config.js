import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Vite config for the SecuCall frontend.
//
// Development: the dev server proxies API + WebTransport to the backend.
// The backend port is read from SECUCALL_PORT (default 8080 for dev, since
// 443 requires root/TLS certs locally).
//
// Production: the built assets are served by the Rust backend (same origin)
// in single-server deployments, or by a static host in split deployments.
// No CORS issues in single-server mode; in split mode the backend has CORS
// configured via SECUCALL_CORS_ORIGIN.

const backendPort = process.env.SECUCALL_PORT || '8080';
const backendUrl = `http://127.0.0.1:${backendPort}`;

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: '0.0.0.0',
    proxy: {
      '/auth': backendUrl,
      '/contacts': backendUrl,
      '/calls': backendUrl,
      '/profile': backendUrl,
      '/invites': backendUrl,
      '/health': backendUrl,
      '/status': backendUrl,
      '/wt': { target: backendUrl, changeOrigin: true },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    target: 'es2022',
  },
  test: {
    environment: 'node',
    globals: true,
    setupFiles: ['./src/lib/__tests__/setup-x25519.js'],
  },
});
