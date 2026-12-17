import { Box, Button, Typography } from '@mui/material'
import type { IntelLine } from '../lib/intel'

// Intel is untrusted. Rendering file contents as React text keeps raw HTML,
// image syntax, and external URLs inert (no request just for opening a page).
export function IntelText({ text }: { text: string }) {
  return <Box component="pre" sx={{ m: 0, p: 1, bgcolor: 'action.hover', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{text}</Box>
}

export function IntelLines({ lines, marked = [], onLine }: {
  lines: IntelLine[]; marked?: number[]; onLine?: (line: number) => void
}) {
  return <Box sx={{ bgcolor: 'action.hover', fontFamily: 'monospace', p: 1 }}>
    {lines.map(([n, text], i) => <Box key={`${n}:${i}`} sx={{ display: 'flex', gap: 1,
      bgcolor: marked.includes(n) ? 'action.selected' : undefined }}>
      {onLine && marked.includes(n) ? <Button size="small" onClick={() => onLine(n)}
        aria-label={`Open at line ${n}`} sx={{ minWidth: '4ch', p: 0 }}>{n}</Button>
        : <Typography component="span" color="text.secondary" sx={{ font: 'inherit', minWidth: '4ch' }}>{n}</Typography>}
      <Box component="span" sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', minHeight: '1.3em' }}>{text}</Box>
    </Box>)}
  </Box>
}
