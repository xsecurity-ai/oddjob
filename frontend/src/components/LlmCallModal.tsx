import { useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Collapse, Dialog, DialogActions,
  DialogContent, DialogTitle, Stack, Typography, alpha,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type LlmCall, type LlmUsagePart } from '../lib/api'
import { neon, themed } from '../theme'

/**
 * What one model call was sent and answered.
 *
 * The server has already masked credentials and cut over-long text; this
 * only lays it out, and says plainly when there is nothing to lay out.
 */

const MONO = `'Share Tech Mono', monospace`

const ROLE_COLOR: Record<string, string> = themed(() => ({
  system: neon.purple, user: neon.cyan, assistant: neon.green, tool: neon.orange,
}))

const body = themed(() => ({
  m: 0, fontFamily: MONO, fontSize: 12, color: neon.text,
  whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
} as const))

function Part({ role, label, text, folded = false }: {
  role: string; label: string; text: string; folded?: boolean
}) {
  const [open, setOpen] = useState(!folded)
  const c = ROLE_COLOR[role] ?? neon.muted
  return (
    <Box sx={{ borderLeft: `2px solid ${alpha(c, 0.6)}`, pl: 1.2 }}>
      {folded
        ? <Button size="small" aria-expanded={open} onClick={() => setOpen(!open)}
            sx={{ p: 0, minWidth: 0, color: c, textTransform: 'none', fontSize: 11.5 }}>
            {open ? '▾' : '▸'} {label}
          </Button>
        : <Typography sx={{ fontSize: 11.5, color: c }}>{label}</Typography>}
      <Collapse in={open} unmountOnExit>
        <Box component="pre" sx={body}>{text || '(empty)'}</Box>
      </Collapse>
    </Box>
  )
}

const LABEL: Record<string, (p: LlmUsagePart) => string> = {
  text: (p) => p.role,
  thinking: (p) => `${p.role}, thinking`,
  tool_call: (p) => `tool call: ${p.name ?? 'unknown'}`,
  tool_result: (p) => `tool result: ${p.name ?? 'unknown'}`,
  note: () => 'note',
}

function Section({ title, parts, system }: {
  title: string; parts: LlmUsagePart[]; system?: string
}) {
  return (
    <Stack component="section" aria-label={title} spacing={1}>
      <Typography sx={{ color: neon.cyan, fontSize: 13, textTransform: 'uppercase' }}>
        {title}
      </Typography>
      {system ? <Part role="system" label="system prompt" text={system} folded /> : null}
      {parts.map((p, i) => (
        <Part key={i} role={p.role} text={p.text}
              label={(LABEL[p.type] ?? LABEL.text)(p)}
              folded={p.type !== 'text' && p.type !== 'note'} />
      ))}
      {!system && !parts.length
        ? <Typography sx={{ fontSize: 12, color: neon.muted }}>(nothing)</Typography>
        : null}
    </Stack>
  )
}

export function LlmCallModal({ project, call, onClose }: {
  project: string; call: LlmCall; onClose: () => void
}) {
  const q = useQuery({
    queryKey: ['agent-usage-call', project, call.id],
    queryFn: () => api.agentUsageCall(project, call.id),
    retry: false,
  })
  const d = q.data
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="md">
      <DialogTitle sx={{ color: neon.cyan, pb: 1 }}>
        {call.label || `${call.kind} call`}
        <Stack direction="row" spacing={0.8} useFlexGap sx={{ flexWrap: 'wrap', mt: 0.5 }}>
          <Chip size="small" label={call.kind} />
          <Chip size="small" label={call.model} />
          {d?.truncated ? <Chip size="small" color="warning" label="truncated" /> : null}
        </Stack>
      </DialogTitle>
      <DialogContent dividers>
        {q.isLoading ? <CircularProgress size={22} /> : null}
        {q.error ? <Alert severity="error">{(q.error as Error).message}</Alert> : null}
        {d && !d.recorded
          ? <Alert severity="info">
              {d.withheld ?? 'Input and output were not recorded for this call. '
                + 'It may be older than recording, past its retention, or made '
                + 'while recording was off.'}
            </Alert>
          : null}
        {d?.recorded
          ? <Stack spacing={2.5}>
              <Section title="Input" parts={d.input} system={d.system} />
              <Section title="Output" parts={d.output} />
            </Stack>
          : null}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  )
}
