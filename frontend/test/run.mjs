/**
 * Every check that needs no browser and no server: `npm run test:logic`.
 *
 * Each test file is bundled by esbuild into a directory of this run's own
 * and executed by node in its own process, several at once. All of them run
 * even when one fails, so one push reports every failure.
 *
 *     node test/run.mjs                 # everything
 *     node test/run.mjs logic render    # only these
 */
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { join } from 'node:path'
import { build } from 'esbuild'

// The DOM tests load CommonJS that calls `require`, which an ES module lacks.
const dom = {
  external: ['util', 'stream', 'async_hooks'],
  banner: { js: "import{createRequire as __cr}from'node:module';const require=__cr(import.meta.url);" },
}

/** name -> a script to run as it is, or a test to bundle first. */
const TESTS = {
  hooks: { script: 'test/hooks.check.mjs' },
  tables: { script: 'test/table.scroll.check.mjs' },
  contrast: { script: 'test/theme.contrast.check.mjs' },
  logic: { entry: 'test/logic.test.ts' },
  render: { entry: 'test/render.test.tsx', ...dom, splitting: true },
  recorder: {
    entry: 'test/recorder.behaviour.test.tsx', ...dom, splitting: true,
    alias: { '@novnc/novnc': './test/rfb-stub.ts' },
  },
  optimistic: { entry: 'test/optimistic.behaviour.test.tsx', ...dom },
  intel: { entry: 'test/intel.test.ts' },
  'intel-behaviour': { entry: 'test/intel.behaviour.test.tsx' },
  'intel-scale': { entry: 'test/intel-library.scale.test.tsx' },
}

const asked = process.argv.slice(2)
const unknown = asked.filter((n) => !(n in TESTS))
if (unknown.length) {
  console.error(`no such test: ${unknown.join(', ')}\navailable: ${Object.keys(TESTS).join(', ')}`)
  process.exit(2)
}
const names = asked.length ? asked : Object.keys(TESTS)
const out = mkdtempSync(join(tmpdir(), 'oddjob-ui-test-'))

async function run(name) {
  const { script, entry, ...options } = TESTS[name]
  const started = Date.now()
  let file = script
  let failure = ''
  if (entry) {
    const outdir = join(out, name)
    try {
      await build({
        entryPoints: { test: entry }, bundle: true, platform: 'node', format: 'esm',
        jsx: 'automatic', outdir, outExtension: { '.js': '.mjs' }, logLevel: 'silent', ...options,
      })
      file = join(outdir, 'test.mjs')
    } catch (e) {
      failure = e.message
    }
  }
  if (!failure) {
    failure = await new Promise((done) => {
      execFile(process.execPath, [file], { maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) =>
        done(error ? `${stdout}${stderr}` || error.message : ''))
    })
  }
  const seconds = ((Date.now() - started) / 1000).toFixed(1)
  console.log(`  ${failure ? 'FAIL' : 'ok  '} ${name} (${seconds}s)`)
  return failure && { name, failure }
}

const failures = []
const queue = [...names]
await Promise.all(Array.from({ length: Math.min(4, availableParallelism()) }, async () => {
  while (queue.length) failures.push(await run(queue.shift()))
}))
rmSync(out, { recursive: true, force: true })

const failed = failures.filter(Boolean)
for (const { name, failure } of failed) console.error(`\n--- ${name} ---\n${failure}`)
console.log(failed.length ? `\n${failed.length} of ${names.length} failed` : `\nall ${names.length} passed`)
process.exit(failed.length ? 1 : 0)
