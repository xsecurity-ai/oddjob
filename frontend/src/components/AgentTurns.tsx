import { useState, type ReactNode } from 'react'
import { Alert, Box, ButtonBase, Collapse, Link, Typography, alpha } from '@mui/material'
import OkIcon from '@mui/icons-material/CheckCircleOutlined'
import FailedIcon from '@mui/icons-material/ErrorOutlined'
import type { AgentStep } from '../lib/api'
import { neon } from '../theme'

export interface ChatTurn {
  role: 'user' | 'agent'
  text: string
  steps?: AgentStep[]
  /** Who typed it, for a turn somebody else asked. */
  author?: string | null
  at?: string | null
  error?: string
}

/** Whether a tool answered with an error, a refusal or a hold. Its result is
 *  JSON, inside the untrusted-data frame when that is on, and may be cut. */
export const stepFailed = (s: AgentStep) =>
  /^(\[UNTRUSTED_DATA [^\n]*\n)?\s*\{\s*"error"\s*:\s*(?!null|""|false)/.test(s.result ?? '')

/** One message. `render` draws its text; without it, it is plain text. */
export function TurnBlock({ t, render }: { t: ChatTurn; render?: (t: ChatTurn) => ReactNode }) {
  const by = [t.author, t.at && new Date(t.at).toLocaleString()].filter(Boolean).join(' · ')
  if (t.role === 'user') {
    return (
      <Box sx={{
        mt: 1.5, ml: 4, p: 1.2, borderRadius: 1.5,
        background: alpha(neon.pink, 0.1),
        border: `1px solid ${alpha(neon.pink, 0.35)}`,
        fontSize: 12.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: neon.text,
      }}>
        {/* Who asked, when it was not you. The point of a shared
            thread is knowing which of you already asked. */}
        {by && (
          <Typography component="span" sx={{
            display: 'block', fontSize: 10, letterSpacing: '0.08em',
            color: alpha(neon.pink, 0.8), mb: 0.4,
          }}>{by}</Typography>
        )}
        {render ? render(t) : t.text}
      </Box>
    )
  }
  return (
    <Box sx={{ mt: 1.5, mr: 2 }}>
      <ToolCalls steps={t.steps?.filter((s) => s.kind === 'tool') ?? []} />
      {t.error
        ? <Alert severity="error" variant="outlined" sx={{ fontSize: 11.5 }}>{t.error}</Alert>
        : <Box sx={{ p: 1.2, borderRadius: 1.5,
                     background: alpha(neon.cyan, 0.06),
                     border: `1px solid ${alpha(neon.cyan, 0.28)}`,
                     fontSize: 12.5, lineHeight: 1.65, wordBreak: 'break-word',
                     whiteSpace: render ? undefined : 'pre-wrap', color: neon.text }}>
            {t.at && <Typography component="span" sx={{
              display: 'block', fontSize: 10, color: neon.muted, mb: 0.4 }}>{by}</Typography>}
            {t.text ? (render ? render(t) : t.text) : '(no answer)'}
          </Box>}
    </Box>
  )
}

/** How many calls of a turn show before the rest are asked for. */
const SHOWN = 8

/** A turn's tool calls. A long run shows its last ones, so what the agent
 *  said is not pushed off the screen. */
function ToolCalls({ steps }: { steps: AgentStep[] }) {
  const [all, setAll] = useState(false)
  const hidden = steps.length > SHOWN ? steps.length - SHOWN : 0
  const failed = steps.slice(0, hidden).filter(stepFailed).length
  return <>
    {hidden > 0 && <Link component="button" underline="hover" aria-expanded={all}
      onClick={() => setAll(!all)} sx={{ fontSize: 11.5, mb: 0.6, display: 'block' }}>
      {all ? 'Show fewer tool calls'
        : `Show ${hidden} earlier tool calls${failed ? ` (${failed} failed)` : ''}`}
    </Link>}
    {steps.map((s, i) => (all || i >= hidden) && <ToolCall key={i} step={s} />)}
  </>
}

/** A tool call on one line, with what it returned underneath. */
function ToolCall({ step }: { step: AgentStep }) {
  const [open, setOpen] = useState(false)
  const failed = stepFailed(step)
  const color = failed ? neon.red : neon.green
  const Icon = failed ? FailedIcon : OkIcon
  const args = Object.entries(step.args || {})
    .map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ')
  const mono = { fontFamily: `'Share Tech Mono', monospace`, fontSize: 10.5 }
  return (
    <Box sx={{ mb: 0.6 }}>
      <ButtonBase onClick={() => setOpen(!open)} aria-expanded={open} sx={{
        width: '100%', justifyContent: 'flex-start', gap: 0.6, py: 0.2, borderRadius: 0.5,
        color: alpha(color, 0.9), '&:hover, &:focus-visible': { color, background: alpha(color, 0.08) },
      }}>
        <Icon sx={{ fontSize: 13 }} />
        <Box component="span" sx={{ ...mono, flexShrink: 0 }}>{failed ? 'failed' : 'ok'}</Box>
        <Box component="span" sx={{ ...mono, minWidth: 0, overflow: 'hidden',
                                    textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {step.tool}({args})
        </Box>
      </ButtonBase>
      <Collapse in={open} unmountOnExit>
        <Box sx={{
          mt: 0.4, p: 1, borderRadius: 1, maxHeight: 260, overflow: 'auto', ...mono,
          background: alpha(neon.bgDeep, 0.8),
          border: `1px solid ${alpha(color, 0.22)}`,
          whiteSpace: 'pre-wrap', wordBreak: 'break-all',
          color: alpha(neon.text, 0.85),
        }}>{args && `${args}\n\n`}{step.result ?? 'No result was kept.'}</Box>
      </Collapse>
    </Box>
  )
}
