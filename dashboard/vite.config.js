import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  // Base path for GitHub Pages project site (served at /<repo>/)
  base: '/Chronosynaptic-Cyber-Threat-Intelligence/',
  plugins: [react()],
})
