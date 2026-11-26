import tailwindcss from '@tailwindcss/vite';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [tailwindcss(), sveltekit()],
  worker: {
    format: 'es'
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:80',
        changeOrigin: true
      },
      '/ws': {
        target: 'ws://127.0.0.1:80',
        ws: true,
        changeOrigin: true
      }
    }
  }
});
