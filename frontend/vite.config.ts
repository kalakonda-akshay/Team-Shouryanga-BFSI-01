import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'

const here = dirname(fileURLToPath(import.meta.url))
const API_TARGET = process.env.VITE_API_TARGET ?? 'http://127.0.0.1:8000'

/**
 * The REST API does not expose config/policy.yaml, so the dev/preview server
 * serves the real file (parsed, read-only, never hardcoded) at /local/policy.
 */
function livePolicy(): Plugin {
  const handler = (_req: unknown, res: { setHeader: (k: string, v: string) => void; statusCode: number; end: (b: string) => void }) => {
    try {
      const file = resolve(here, '../config/policy.yaml')
      const doc = parse(readFileSync(file, 'utf-8'))
      res.setHeader('Content-Type', 'application/json')
      res.setHeader('Cache-Control', 'no-store')
      res.end(JSON.stringify(doc))
    } catch (e) {
      res.statusCode = 500
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify({ error: `Cannot read ../config/policy.yaml: ${(e as Error).message}` }))
    }
  }
  return {
    name: 'live-policy-yaml',
    configureServer(s) { s.middlewares.use('/local/policy', handler) },
    configurePreviewServer(s) { s.middlewares.use('/local/policy', handler) },
  }
}

const proxy = {
  '/api': {
    target: API_TARGET,
    changeOrigin: true,
    rewrite: (p: string) => p.replace(/^\/api/, ''),
  },
}

export default defineConfig({
  plugins: [react(), livePolicy()],
  build: { sourcemap: false },
  server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
  preview: { host: '127.0.0.1', port: 5173, proxy },
})
