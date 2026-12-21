import { useEffect, useState } from 'react'
import {
  Alert, Box, Button, CircularProgress, Dialog, DialogActions, DialogContent,
  DialogTitle, Paper, Stack, Tab, Tabs, Typography,
} from '@mui/material'
import { api, ApiError, type RecordingTrace } from '../lib/api'

const PAGE_SIZE = 20

/** Mount only while viewing. The full trace never goes through the query cache. */
export function RecordingTraceDialog({ project, id, onClose, onReview }: {
  project: string; id: number; onClose: () => void; onReview?: () => void
}) {
  const [trace, setTrace] = useState<RecordingTrace>()
  const [error, setError] = useState('')
  const [tab, setTab] = useState<'interaction' | 'http'>('interaction')
  const [page, setPage] = useState(0)

  useEffect(() => {
    const request = new AbortController()
    void api.getRecordingTrace(project, id, request.signal).then(({ trace }) => {
      if (!request.signal.aborted) setTrace(trace)
    }).catch((err: unknown) => {
      if (!request.signal.aborted) setError(err instanceof ApiError && err.status === 403
        ? 'Project write access is required to view this trace.' : 'Could not load this saved trace.')
    })
    return () => request.abort()
  }, [project, id])

  const events = (trace?.events ?? []).map((event, index) => ({ event, index }))
    .filter(({ event }) => (event.kind === 'http') === (tab === 'http'))
  const start = page * PAGE_SIZE
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="md" aria-labelledby="recording-trace-title">
      <DialogTitle id="recording-trace-title">Trace for recording #{id}</DialogTitle>
      <DialogContent dividers>
        <Alert severity="warning">Trace details can contain passwords, tokens, and application data. Details are hidden until revealed.</Alert>
        {error && <Alert severity="error" sx={{ mt: 2 }}>{error}</Alert>}
        {!trace && !error && <CircularProgress size={24} aria-label="Loading trace" sx={{ mt: 2 }} />}
        {trace && <>
          <Tabs value={tab} onChange={(_, value: typeof tab) => { setTab(value); setPage(0) }} aria-label="Trace event types">
            <Tab value="interaction" label="Interactions" />
            <Tab value="http" label="HTTP traffic" />
          </Tabs>
          <Stack spacing={1} sx={{ mt: 1 }}>
            {events.length === 0 && <Typography color="text.secondary">No events in this view.</Typography>}
            {events.slice(start, start + PAGE_SIZE).map(({ event, index }) => (
              <TraceEvent key={index} event={event} index={index} />
            ))}
          </Stack>
          {events.length > PAGE_SIZE && <Stack direction="row" spacing={1} sx={{ mt: 1, alignItems: 'center' }}>
            <Button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous events</Button>
            <Typography variant="body2">{start + 1}–{Math.min(start + PAGE_SIZE, events.length)} of {events.length}</Typography>
            <Button disabled={start + PAGE_SIZE >= events.length} onClick={() => setPage(page + 1)}>Next events</Button>
          </Stack>}
        </>}
      </DialogContent>
      <DialogActions>
        {onReview && <Button onClick={onReview}>Review with agent</Button>}
        <Button onClick={onClose}>Close trace</Button>
      </DialogActions>
    </Dialog>
  )
}

const eventLabels: Record<string, string> = {
  navigation: 'Navigation', click: 'Click', input: 'Entered value', submit: 'Form submission',
  keydown: 'Keystroke', page: 'Page snapshot', http: 'HTTP exchange', error: 'Browser error',
}

function TraceEvent({ event, index }: { event: RecordingTrace['events'][number]; index: number }) {
  const [revealed, setRevealed] = useState(false)
  const [copyStatus, setCopyStatus] = useState('')
  const label = eventLabels[event.kind] ?? 'Recorded event'
  const rendered = revealed ? JSON.stringify(event, null, 2) : ''
  const copy = async (text: string, button: HTMLElement) => {
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text)
      else if (!copyWithSelection(text, button)) throw new Error('Clipboard unavailable')
      setCopyStatus('Copied.')
    } catch {
      setCopyStatus('Could not copy automatically. Select and copy the revealed text.')
    }
  }
  return (
    <Paper variant="outlined" sx={{ p: 1.5 }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Typography variant="subtitle2">Event {index} · {label}</Typography>
        <Button size="small" aria-label={`${revealed ? 'Hide' : 'Reveal'} event ${index}`}
          onClick={() => { setRevealed(!revealed); setCopyStatus('') }}>
          {revealed ? 'Hide details' : 'Reveal details'}
        </Button>
        {revealed && <Button size="small" onClick={(e) => void copy(rendered, e.currentTarget)}>Copy details</Button>}
        {revealed && event.kind === 'input' && typeof event.value === 'string' && (
          <Button size="small" onClick={(e) => void copy(String(event.value), e.currentTarget)}>Copy value</Button>
        )}
      </Stack>
      {revealed && <Box component="pre" sx={{ maxHeight: '50vh', overflow: 'auto', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', mb: 0 }}>
        {rendered}
      </Box>}
      {copyStatus && <Typography role="status" variant="body2">{copyStatus}</Typography>}
    </Paper>
  )
}

/** Private HTTP has no Clipboard API. Keep selection and copy in the click's
 *  synchronous stack, and keep focus inside the dialog's focus trap. */
function copyWithSelection(text: string, button: HTMLElement): boolean {
  if (typeof document.execCommand !== 'function') return false
  const focused = document.activeElement instanceof HTMLElement ? document.activeElement : button
  const selection = document.getSelection()
  const ranges = selection ? Array.from({ length: selection.rangeCount }, (_, i) => selection.getRangeAt(i).cloneRange()) : []
  const input = focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement ? focused : null
  const from = input?.selectionStart
  const to = input?.selectionEnd
  const field = document.createElement('textarea')
  field.value = text
  field.readOnly = true
  field.tabIndex = -1
  field.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none;'
  const parent = button.closest('[role="dialog"]') ?? document.body
  parent.appendChild(field)
  try {
    field.focus({ preventScroll: true })
    field.select()
    return document.execCommand('copy')
  } finally {
    field.value = ''
    field.remove()
    focused.focus({ preventScroll: true })
    if (input && from != null && to != null) input.setSelectionRange(from, to)
    else if (selection && ranges.length) {
      selection.removeAllRanges()
      ranges.forEach((range) => selection.addRange(range))
    }
  }
}
