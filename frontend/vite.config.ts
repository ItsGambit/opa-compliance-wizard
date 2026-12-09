/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [tailwindcss(), react()],
  build: {
    rolldownOptions: {
      output: {
        // 5.62.0: a chunk made only of Folder Builder add-on modules (and the third-party code only they use) gets the add-on's
        // file name prefix. tools/release.py moves exactly those files out of the main download and into the add-on package,
        // and fails the build if any other file mentions the add-on.
        chunkFileNames: (chunk: { moduleIds: string[] }) => {
          const addonSource = (id: string) => id.includes('/src/addons/folder-builder/')
          const ids = chunk.moduleIds
          const onlyAddonOrVendor = ids.every(id => addonSource(id) || id.includes('/node_modules/') || id.startsWith('\0'))
          return ids.some(addonSource) && onlyAddonOrVendor ? 'assets/addon-folder-builder-[name]-[hash].js' : 'assets/[name]-[hash].js'
        },
      },
    },
  },
  server: {
    // the shared CSV test cases live in ../tests/fixtures (read by the server's tests too)
    fs: { allow: ['..'] },
    proxy: {
      // changeOrigin: the backend refuses a Host other than its own
      // loopback name and port (5.53.0 local-mode Host check).
      '/api': { target: 'http://localhost:8766', changeOrigin: true },
    },
  },
  // Vitest reads this same config -- no separate vitest.config.ts needed.
  // jsdom (not happy-dom) since useAccessBootstrapJob's tests rely on
  // window.setInterval/clearInterval timer semantics jsdom implements
  // more completely.
  test: {
    environment: 'jsdom',
    globals: true,
  },
})
