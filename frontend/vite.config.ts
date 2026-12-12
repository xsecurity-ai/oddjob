import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { existsSync, readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// The version this UI bundle was built from, stamped in at build time so
// the Health card can show it beside the server's own version. The two
// are built from one commit in one image, so they normally match; when
// they DO NOT, it means exactly one thing — the served bundle is older
// than the backend (a stale browser cache, or a frontend baked into an
// image whose backend was since updated). That is a question we could not
// answer before: the server version was visible, the UI's was not.
//
// Resolved to match backend/app/version.py exactly, so a match is a match
// and a mismatch is real rather than a formatting difference:
//   1. ODDJOB_VERSION in the environment wins (a build arg can state it).
//   2. else the nearest VERSION file walking up, plus -dev-<commit time>
//      when a .git sits beside it (a checkout is a development build).
//   3. else "unknown" — a third state, not a guessed release number.
// In the Docker ui stage the repository-root VERSION is COPYed in beside
// this config and there is no .git, so the walk finds the bare release
// number — identical to what version.py reads from /app/VERSION.
function resolveUiVersion(): string {
  const env = (process.env.ODDJOB_VERSION || '').trim()
  if (env) return env
  let dir = dirname(fileURLToPath(import.meta.url))
  for (let i = 0; i < 8; i++) {
    const f = join(dir, 'VERSION')
    if (existsSync(f)) {
      const base = readFileSync(f, 'utf8').trim()
      if (!base) break
      if (existsSync(join(dir, '.git'))) {
        let stamp = 'unknown'
        try {
          stamp = execFileSync('git', ['-C', dir, 'log', '-1', '--format=%ct'],
            { encoding: 'utf8', timeout: 5000 }).trim() || 'unknown'
        } catch {
          // git unavailable is a fact about the toolchain, not the source:
          // keep the -dev- marker, report the stamp as unknown. Same choice
          // version.py makes, for the same reason.
        }
        return `${base}-dev-${stamp}`
      }
      return base
    }
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return 'unknown'
}

export default defineConfig({
  plugins: [react()],
  define: {
    __UI_VERSION__: JSON.stringify(resolveUiVersion()),
  },
  server: {
    port: 5173,
    proxy: {
      // Same-origin in dev, so no CORS and the SSE stream behaves like it
      // will in production.
      // Vite's dev proxy streams SSE through unbuffered, so /api/events works
      // as-is. In production the API serves the built SPA itself, so there is
      // no proxy in the path at all. Behind nginx, set proxy_buffering off.
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: { outDir: 'dist', sourcemap: true },
})
