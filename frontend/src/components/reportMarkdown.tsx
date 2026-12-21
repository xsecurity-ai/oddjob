/**
 * A Markdown preview that is safe by construction, with no dependency.
 *
 * Why not `react-markdown` + `DOMPurify`, which would be the obvious
 * choice: `react-markdown` drags remark, micromark and a dozen packages
 * into a lazy chunk, and `DOMPurify` needs a DOM. This renders straight to
 * React ELEMENTS rather than to an HTML string, so there is no HTML to
 * sanitise and no `dangerouslySetInnerHTML` anywhere in the path — a
 * script tag written into a report's markdown is text, because the parser
 * never produces a script element. That is the whole security argument and
 * it does not depend on a blocklist being complete.
 *
 * What it supports is what a finding needs: headings, paragraphs, lists,
 * tables, fenced code with a language label, block quotes, horizontal
 * rules, inline code, bold, italic, links and images with an allow-listed
 * scheme. Anything it does not understand stays literal text, which is the
 * honest failure for a preview — the operator sees it and can fix it.
 *
 * Images are resolved through `resolveImage`, which the view uses to turn
 * `images/shot.png` into an object URL from the report's own attachments.
 * A remote image is rendered as a labelled placeholder and never fetched:
 * opening a customer's report must not contact a third party, and the
 * backend refuses the same thing on export.
 */

import type { ReactNode } from 'react'
import { Box, Typography, alpha, useTheme } from '@mui/material'
import { groupBlocks } from '../lib/markdownDoc'
import { TYPE } from '../views/reportStyles'

/** A heading, so the outline can be shown beside the editor. */
export interface OutlineEntry { level: number; text: string; line: number }

export interface RenderOptions {
  /** `images/shot.png` -> an object URL, or null when it is not attached.
   *  Without it, an image renders as its alt text and a note. */
  resolveImage?: (src: string) => string | null
  inertLinks?: boolean
}

const SAFE_LINK = /^(https?:|mailto:|tel:|#)/i
const ESCAPABLE = /[!-/:-@[-`{-~]/

/* ------------------------------------------------------------------ inline */

interface Inline { kind: 'text' | 'code' | 'strong' | 'em' | 'link' | 'image'
                  text: string; href?: string }

/** Split one line of inline markdown. Deliberately single-pass: nested
 *  emphasis is not a thing a finding needs, and every attempt at parsing
 *  it correctly is where a parser starts guessing at attacker input. */
function parseInline(src: string): Inline[] {
  const out: Inline[] = []
  let i = 0
  const push = (n: Inline) => {
    const last = out[out.length - 1]
    if (n.kind === 'text' && last?.kind === 'text') last.text += n.text
    else out.push(n)
  }
  while (i < src.length) {
    const ch = src[i]
    if (ch === '\\' && ESCAPABLE.test(src[i + 1] ?? '')) { push({ kind: 'text', text: src[i + 1] }); i += 2; continue }
    if (ch === '`') {
      const end = src.indexOf('`', i + 1)
      if (end > i) { push({ kind: 'code', text: src.slice(i + 1, end) }); i = end + 1; continue }
    }
    if (ch === '!' && src[i + 1] === '[') {
      const m = /^!\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/.exec(src.slice(i))
      if (m) { push({ kind: 'image', text: m[1], href: m[2] }); i += m[0].length; continue }
    }
    if (ch === '[') {
      const m = /^\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/.exec(src.slice(i))
      if (m) { push({ kind: 'link', text: m[1], href: m[2] }); i += m[0].length; continue }
    }
    if (ch === '*' && src[i + 1] === '*') {
      const end = src.indexOf('**', i + 2)
      if (end > i + 2) { push({ kind: 'strong', text: src.slice(i + 2, end) }); i = end + 2; continue }
    }
    if (ch === '*') {
      const end = src.indexOf('*', i + 1)
      if (end > i + 1) { push({ kind: 'em', text: src.slice(i + 1, end) }); i = end + 1; continue }
    }
    if (ch === '_' && (i === 0 || /\W/.test(src[i - 1]))) {
      const end = src.indexOf('_', i + 1)
      if (end > i + 1 && /\W/.test(src[end + 1] ?? ' ')) {
        push({ kind: 'em', text: src.slice(i + 1, end) }); i = end + 1; continue
      }
    }
    push({ kind: 'text', text: ch }); i += 1
  }
  return out
}

/** THE INLINE NODES KEEP THE RENDERER'S OUTPUT AND CHANGE ONLY ITS CLOTHES.
 *
 *  Code is a plain panel in the body's own text colour, a link keeps the
 *  word it was written with and carries its target in a title, and an
 *  image that is not attached says so in body copy rather than in a
 *  warning colour: a missing attachment is a fact about the document,
 *  not an error in it. None of this touches what the parser produces or
 *  what it refuses to produce — the security argument is unchanged. */

function InlineNodes({ nodes, options, keyBase }: {
  nodes: Inline[]; options: RenderOptions; keyBase: string
}): ReactNode {
  const theme = useTheme()
  const rule = alpha(theme.palette.text.primary, 0.16)
  const target = alpha(theme.palette.text.primary, 0.55)
  return nodes.map((n, idx) => {
    const key = `${keyBase}-${idx}`
    switch (n.kind) {
      case 'code':
        return (
          <Box component="code" key={key} sx={{
            fontFamily: 'inherit', fontSize: '0.94em',
            px: 0.5, py: 0.05, borderRadius: 0.5,
            bgcolor: alpha(theme.palette.text.primary, 0.08),
            border: `1px solid ${rule}`, color: 'text.primary',
            whiteSpace: 'pre-wrap', wordBreak: 'break-word',
          }}>{n.text}</Box>
        )
      case 'strong':
        return <Box component="strong" key={key}>{InlineNodes({ nodes: parseInline(n.text), options, keyBase: key })}</Box>
      case 'em':
        return <Box component="em" key={key}>{InlineNodes({ nodes: parseInline(n.text), options, keyBase: key })}</Box>
      case 'link': {
        const href = n.href ?? ''
        if (options.inertLinks || !SAFE_LINK.test(href)) {
          // Relative and unknown schemes are shown as text with the target
          // beside it: a preview must not navigate to something the report
          // never meant to reach.
          return (
            <Box component="span" key={key}>
              <Box component="span" sx={{ textDecoration: 'underline',
                textUnderlineOffset: 2, textDecorationColor: rule }}>{n.text}</Box>
              <Box component="span" sx={{ color: target, ml: 0.4, fontSize: '0.9em' }}>
                ({href})
              </Box>
            </Box>
          )
        }
        return (
          <Box component="a" key={key} href={href} target="_blank"
            rel="noreferrer noopener" title={href}
            sx={{ color: 'text.primary', textDecoration: 'underline',
                  textDecorationColor: target, textUnderlineOffset: 2 }}>
            {n.text}
          </Box>
        )
      }
      case 'image': {
        const src = n.href ?? ''
        const local = options.resolveImage?.(src) ?? null
        if (local) {
          return (
            <Box component="img" key={key} src={local} alt={n.text}
              sx={{ display: 'block', maxWidth: '100%', my: 1, borderRadius: 1,
                    border: `1px solid ${rule}` }} />
          )
        }
        return (
          <Box component="span" key={key} sx={{
            display: 'inline-flex', alignItems: 'baseline', gap: 0.6, my: 0.5,
            px: 0.8, py: 0.3, borderRadius: 1, fontSize: TYPE.ui,
            color: target, border: `1px dashed ${rule}`,
          }}>image not attached: {n.text || src}
            <Box component="span" sx={{ opacity: 0.7 }}>{src}</Box>
          </Box>
        )
      }
      default:
        return <Box component="span" key={key} sx={{ whiteSpace: 'pre-wrap' }}>{n.text}</Box>
    }
  })
}

/* ------------------------------------------------------------------ blocks */

// Every block carries the line it starts on and, where it covers more
// than one, `span`: the number of source lines it occupies. The span is
// what lets `groupBlocks` tell "the next line" from "the line after the
// paragraph that just ran for three lines" — without it, a two-line
// paragraph followed by a blank line and another paragraph looked
// adjacent and the blank line was lost.
type Block =
  | { kind: 'heading'; level: number; text: string; line: number; span: number }
  | { kind: 'para'; text: string; line: number; span: number }
  | { kind: 'list'; ordered: boolean; items: string[]; line: number; span: number }
  | { kind: 'code'; lang: string; text: string; line: number; span: number }
  | { kind: 'quote'; text: string; line: number; span: number }
  | { kind: 'table'; head: string[]; rows: string[][]; line: number; span: number }
  | { kind: 'hr'; line: number; span: number }

const FENCE = /^\s*(```|~~~)\s*([\w+-]*)\s*$/
const HEADING = /^(#{1,6})\s+(.*\S)\s*$/
const UL = /^\s*[-*+]\s+(.*)$/
const OL = /^\s*\d+[.)]\s+(.*)$/

function splitRow(line: string): string[] {
  const t = line.trim().replace(/^\|/, '').replace(/\|$/, '')
  return t.split('|').map((c) => c.trim())
}

/** Block structure. A line that is not understood starts or continues a
 *  paragraph, so nothing is ever dropped. */
export function parseBlocks(src: string): Block[] {
  const lines = (src ?? '').replace(/\r\n?/g, '\n').split('\n')
  const out: Block[] = []
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    const lineNo = i + 1
    if (!line.trim()) { i += 1; continue }

    const fence = FENCE.exec(line)
    if (fence) {
      const close = line.trim().startsWith('~~~') ? '~~~' : '```'
      const body: string[] = []
      i += 1
      while (i < lines.length && lines[i].trim() !== close && !lines[i].trim().startsWith(close)) {
        body.push(lines[i]); i += 1
      }
      i += 1
      out.push({ kind: 'code', lang: fence[2] || '', text: body.join('\n'),
                 line: lineNo, span: i - lineNo + 1 })
      continue
    }
    const h = HEADING.exec(line)
    if (h) {
      out.push({ kind: 'heading', level: h[1].length, text: h[2], line: lineNo, span: 1 })
      i += 1; continue
    }
    if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(line)) {
      out.push({ kind: 'hr', line: lineNo, span: 1 })
      i += 1; continue
    }

    if (line.trim().startsWith('|') && i + 1 < lines.length
        && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[i + 1]) && lines[i + 1].includes('-')) {
      const head = splitRow(line)
      i += 2
      const rows: string[][] = []
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(splitRow(lines[i])); i += 1
      }
      out.push({ kind: 'table', head, rows, line: lineNo, span: i - lineNo })
      continue
    }

    if (UL.test(line) || OL.test(line)) {
      const ordered = !UL.test(line)
      const items: string[] = []
      const re = ordered ? OL : UL
      const start = i
      while (i < lines.length) {
        const m = re.exec(lines[i])
        if (m) { items.push(m[1]); i += 1; continue }
        // A continuation line belongs to the item above it.
        if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && items.length) {
          items[items.length - 1] += ' ' + lines[i].trim(); i += 1; continue
        }
        // One blank line does not end a list: CommonMark's "loose list"
        // is the same list, and the preview's join rule depends on the
        // span saying so.
        if (!lines[i].trim() && i + 1 < lines.length && re.test(lines[i + 1])) {
          i += 1; continue
        }
        break
      }
      out.push({ kind: 'list', ordered, items, line: lineNo, span: i - start })
      continue
    }

    if (line.trim().startsWith('>')) {
      const body: string[] = []
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        body.push(lines[i].replace(/^\s*>\s?/, '')); i += 1
      }
      out.push({ kind: 'quote', text: body.join('\n'), line: lineNo, span: i - lineNo })
      continue
    }

    const para: string[] = [line]
    i += 1
    while (i < lines.length && lines[i].trim() && !FENCE.test(lines[i])
           && !HEADING.test(lines[i]) && !UL.test(lines[i]) && !OL.test(lines[i])
           && !lines[i].trim().startsWith('>') && !lines[i].trim().startsWith('|')) {
      para.push(lines[i]); i += 1
    }
    out.push({ kind: 'para', text: para.join('\n'), line: lineNo, span: para.length })
  }
  return out
}

/** Every heading, for the outline beside the editor. */
export function outline(src: string): OutlineEntry[] {
  const out: OutlineEntry[] = []
  let inFence = false
  src.split('\n').forEach((line, i) => {
    if (FENCE.test(line)) { inFence = !inFence; return }
    if (inFence) return
    const m = HEADING.exec(line)
    if (m) out.push({ level: m[1].length, text: m[2], line: i + 1 })
  })
  return out
}

/** Where each heading's section ends: the line before the next heading of
 *  the same or a higher level, or the end of the document. Pure and
 *  exported for the editor's outline, which selects a section when one
 *  is clicked — a "jump to" that only moves the caret is a jump to the
 *  wrong place once the document is longer than a screen. */
export function sectionEnds(entries: OutlineEntry[], total: number): number[] {
  return entries.map((h, i) => {
    for (let j = i + 1; j < entries.length; j++) {
      if (entries[j].level <= h.level) return entries[j].line - 1
    }
    return total
  })
}

/* ------------------------------------------------------------------ render */

export function MarkdownView({ markdown, options = {}, fontSize = TYPE.body }: {
  markdown: string
  options?: RenderOptions
  fontSize?: number
}) {
  const theme = useTheme()
  // Adjacent blocks are merged first: see groupBlocks. Without it a
  // paragraph continued after a blank line renders as a second box with
  // a block's margin through the middle of one sentence.
  const blocks = groupBlocks(parseBlocks(markdown))
  const faint = alpha(theme.palette.text.primary, 0.72)
  // The preview's chrome comes from the theme, not from literals: the
  // same document is read on a light scheme and a dark one, and a fixed
  // navy panel on Solarized Light is a rendering fault. Ordinary
  // headings, a plain code panel, neutral table rules -- the palette
  // decides the colours and this decides the shapes.
  const rule = theme.palette.divider
  const panel = alpha(theme.palette.text.primary, 0.05)
  const panelBorder = alpha(theme.palette.text.primary, 0.16)
  const mono = theme.typography.fontFamily
  return (
    <Box sx={{
      fontSize, lineHeight: 1.66, color: 'text.primary',
      // Keep the report-editor preview unchanged. Intel emits no anchors,
      // so readers can select text and interact with overflowing blocks.
      ...(options.inertLinks ? {} : { pointerEvents: 'none' }),
      '& > *:first-of-type': { mt: 0 },
      '& > *:last-child': { mb: 0 },
    }}>
      {blocks.map((b, idx) => {
        const k = `b${idx}`
        switch (b.kind) {
          case 'heading': {
            // A document's own proportion: h1 is the title, and the
            // rest step down toward body copy. No display face -- an
            // Orbitron h1 over 13px mono reads as a billboard. In em,
            // because this is the document's scale rather than the
            // app's: the six steps are relative to body copy, so the
            // preview keeps its proportions if body copy ever moves.
            const size = ['1.55em', '1.3em', '1.15em', '1.08em', '1em', '1em'][b.level - 1] ?? '1em'
            return (
              <Typography key={k} component={`h${Math.min(b.level + 1, 6)}` as 'h2'}
                sx={{ mt: idx === 0 ? 0 : 2.4, mb: 0.75, fontSize: size,
                      fontWeight: b.level <= 2 ? 700 : 600, lineHeight: 1.3,
                      color: 'text.primary' }}>
                <InlineNodes nodes={parseInline(b.text)} options={options} keyBase={k} />
              </Typography>
            )
          }
          case 'para':
            return (
              <Typography key={k} component="p" sx={{ my: 1, whiteSpace: 'pre-wrap' }}>
                <InlineNodes nodes={parseInline(b.text)} options={options} keyBase={k} />
              </Typography>
            )
          case 'list': {
            const Comp = b.ordered ? 'ol' : 'ul'
            return (
              <Box key={k} component={Comp} sx={{ my: 1, pl: 3, '& li': { my: 0.35 } }}>
                {b.items.map((it, j) => (
                  <li key={j}><InlineNodes nodes={parseInline(it)} options={options} keyBase={`${k}-${j}`} /></li>
                ))}
              </Box>
            )
          }
          case 'code':
            return (
              <Box key={k} sx={{ my: 1.2, position: 'relative' }}>
                {b.lang && (
                  <Box sx={{ position: 'absolute', top: 5, right: 9, fontSize: TYPE.micro,
                             letterSpacing: '0.06em', textTransform: 'uppercase',
                             color: alpha(theme.palette.text.primary, 0.5) }}>{b.lang}</Box>
                )}
                <Box component="pre" sx={{
                  m: 0, p: 1.2, pr: 4, overflow: 'auto', maxHeight: 360,
                  fontSize: TYPE.cell, lineHeight: 1.5, borderRadius: 1,
                  fontFamily: mono,
                  bgcolor: panel, border: `1px solid ${panelBorder}`,
                  color: 'text.primary',
                }}>{b.text}</Box>
              </Box>
            )
          case 'quote':
            return (
              <Box key={k} sx={{ my: 1, pl: 1.5, borderLeft: `3px solid ${alpha(theme.palette.text.primary, 0.3)}`,
                                 color: faint }}>
                <InlineNodes nodes={parseInline(b.text)} options={options} keyBase={k} />
              </Box>
            )
          case 'table':
            return (
              <Box key={k} sx={{ my: 1.2, overflowX: 'auto' }}>
                <Box component="table" sx={{
                  borderCollapse: 'collapse', fontSize: TYPE.cell,
                  '& th, & td': { px: 1, py: 0.5, borderBottom: `1px solid ${rule}` },
                  '& th': { textAlign: 'left', color: 'text.primary', fontWeight: 700,
                            borderBottomColor: alpha(theme.palette.text.primary, 0.32) },
                }}>
                  <thead><tr>{b.head.map((c, j) => (
                    <th key={j}><InlineNodes nodes={parseInline(c)} options={options} keyBase={`${k}h${j}`} /></th>
                  ))}</tr></thead>
                  <tbody>{b.rows.map((r, ri) => (
                    <tr key={ri}>{r.map((c, ci) => (
                      <td key={ci}><InlineNodes nodes={parseInline(c)} options={options} keyBase={`${k}r${ri}c${ci}`} /></td>
                    ))}</tr>
                  ))}</tbody>
                </Box>
              </Box>
            )
          default:
            return <Box key={k} component="hr" sx={{ my: 2, border: 0,
              borderTop: `1px solid ${rule}` }} />
        }
      })}
    </Box>
  )
}
