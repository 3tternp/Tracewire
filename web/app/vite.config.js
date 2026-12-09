import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The Go binary embeds ../static, so the build lands there. `go build` then needs no Node.
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../static', emptyOutDir: true },
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/healthz': 'http://127.0.0.1:8080' } },
  test: { environment: 'jsdom', globals: true, setupFiles: './src/setupTests.js' },
});
