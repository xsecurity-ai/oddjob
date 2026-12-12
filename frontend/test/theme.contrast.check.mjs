// Theme contrast guard.
//
// The palettes are the one place "sometimes you can't see the text" is
// decided, and it was decided wrong on a few schemes: a comment-grey `muted`
// that vanishes into the background, or an accent used as a chip label whose
// luminance sits right on top of the surface it prints on. This check reads
// src/palettes.ts, reconstructs every theme's slots, and holds each pair that
// actually carries text to a WCAG contrast floor, so a new theme (or an edit
// to an old one) that ships unreadable text fails here rather than on a user's
// screen.
//
// Thresholds, by how the slot is used:
//   text   body copy            >= 4.5 on every surface (AA normal text)
//   muted  secondary text       >= 4.0 on bg and paper
//   accent chip / label / link  >= 3.1 on bg and paper (AA large/UI; these
//          print bold and larger than body, so the large-text bar applies)
//
// Run: node test/theme.contrast.check.mjs

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, '..', 'src', 'palettes.ts'), 'utf8')

// --- WCAG relative luminance + contrast ratio ---------------------------
function lum(hex) {
  const h = hex.replace('#', '')
  const n = h.length === 3
    ? h.split('').map((c) => c + c).join('')
    : h
  const v = [0, 2, 4].map((i) => parseInt(n.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
}
function contrast(a, b) {
  const la = lum(a), lb = lum(b)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

// --- Parse THEMES out of the source (format is uniform) -----------------
// Each entry: id: '...', ... palette: { bg: '#..', ... }. We pull the id and
// the thirteen slot colors per block between `{ id:` boundaries.
const SLOTS = ['bg', 'bgDeep', 'paper', 'raised', 'pink', 'cyan', 'yellow',
  'orange', 'green', 'red', 'purple', 'text', 'muted']

const themes = []
const blocks = src.split(/\n\s*\{\s*\n?\s*id:/).slice(1)
for (const b of blocks) {
  const idM = b.match(/^\s*'([^']+)'/)
  if (!idM) continue
  const id = idM[1]
  const nameM = b.match(/name:\s*'([^']+)'|name:\s*"([^"]+)"/)
  const name = nameM ? (nameM[1] || nameM[2]) : id
  const pal = {}
  for (const s of SLOTS) {
    const m = b.match(new RegExp(`\\b${s}:\\s*'(#[0-9a-fA-F]{3,6})'`))
    if (m) pal[s] = m[1]
  }
  if (SLOTS.every((s) => pal[s])) themes.push({ id, name, pal })
}

const ACCENTS = ['pink', 'cyan', 'yellow', 'orange', 'green', 'red', 'purple']
let fails = 0
let checked = 0

function want(theme, fg, bg, min, label) {
  const r = contrast(theme.pal[fg], theme.pal[bg])
  checked++
  if (r + 1e-9 < min) {
    fails++
    console.log(`  FAIL ${theme.name.padEnd(18)} ${label.padEnd(18)} `
      + `${theme.pal[fg]} on ${theme.pal[bg]} = ${r.toFixed(2)} (need ${min})`)
  }
}

for (const t of themes) {
  // Body text must read on every surface it can land on.
  for (const surf of ['bg', 'paper', 'raised']) {
    want(t, 'text', surf, 4.5, `text/${surf}`)
  }
  // Secondary text.
  for (const surf of ['bg', 'paper']) {
    want(t, 'muted', surf, 4.0, `muted/${surf}`)
  }
  // Accents print as chip labels, status text and links.
  for (const a of ACCENTS) {
    for (const surf of ['bg', 'paper']) {
      want(t, a, surf, 3.1, `${a}/${surf}`)
    }
  }
}

console.log(`theme contrast: ${themes.length} themes, ${checked} pairs checked, `
  + `${fails} below floor`)
if (!themes.length) {
  console.log('  FAIL parsed no themes — palettes.ts format changed?')
  process.exit(1)
}
if (fails) process.exit(1)
console.log('theme contrast check: ok')
