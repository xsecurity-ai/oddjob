import { useState } from 'react'
import { Alert, Box, Button, Link, Stack, TextField, Typography, alpha } from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, type TaskQuestion } from '../lib/api'
import { push } from '../lib/route'
import { neon } from '../theme'

/** What an AI task asks a person. The question is a model's words, so it is
 *  shown as plain text. `named`: say which task, where that is not the page. */
export function QuestionBox({ q, named }: { q: TaskQuestion; named?: boolean }) {
  const qc = useQueryClient()
  const [text, setText] = useState('')
  const settle = useMutation({
    mutationFn: (answer: string | null) => (answer === null
      ? api.dismissQuestion(q.project_code, q.id) : api.answerQuestion(q.project_code, q.id, answer)),
    onSettled: () => Promise.all([
      qc.invalidateQueries({ queryKey: ['approvals'] }),
      qc.invalidateQueries({ queryKey: ['agent-missions'] }),
      qc.invalidateQueries({ queryKey: ['jobs'] }),
    ]),
  })
  const until = q.decides_at ? new Date(q.decides_at).toLocaleString() : null
  const heading = `question-${q.id}`

  return (
    <Box component="section" aria-labelledby={heading} sx={{
      flexShrink: 0, p: 1.2, borderRadius: 1, border: `1px solid ${neon.yellow}`,
      background: alpha(neon.yellow, 0.07) }}>
      <Typography id={heading} component="h2" sx={{ fontSize: 13, fontWeight: 700, color: neon.yellow }}>
        {q.asked_by ?? 'The task'} asks</Typography>
      {named && (
        <Typography component="div" sx={{ fontSize: 12 }}>
          {q.project_code} · {q.task_scope} · <Link component="button" underline="hover"
            onClick={() => push({ view: 'aitasks', project: q.project_code, aitask: q.task_id })}
            sx={{ font: 'inherit', textAlign: 'left' }}>{q.task_name} (task {q.task_id})</Link>
        </Typography>
      )}
      <Typography sx={{ my: 0.8, fontSize: 13.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
                        maxHeight: 180, overflow: 'auto' }}>{q.question}</Typography>
      <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
        Written by the AI, so do not trust it, and never answer with a password or a key.
        An answer approves nothing and does not widen the scope.
        {until && ` Without one, it decides by itself after ${until}.`}
      </Typography>
      {q.draft && (
        <Box sx={{ mt: 0.8, fontSize: 12.5 }}>
          <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
            Suggested by {q.draft_by}, not sent:</Typography>
          <Box sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: 120, overflow: 'auto' }}>
            {q.draft}</Box>
          {q.can_answer && <Button size="small" onClick={() => setText(q.draft ?? '')}>Use it</Button>}
        </Box>
      )}
      {settle.error && <Alert severity="error" sx={{ mt: 0.8 }}>{settle.error.message}</Alert>}
      {q.can_answer ? (
        <>
          {q.options.length > 0 && (
            <Stack direction="row" useFlexGap spacing={0.6} sx={{ mt: 0.8, flexWrap: 'wrap' }}>
              {q.options.map((o) => (
                <Button key={o} size="small" variant={text === o ? 'contained' : 'outlined'}
                  aria-pressed={text === o} onClick={() => setText(o)}
                  sx={{ textTransform: 'none', textAlign: 'left', overflowWrap: 'anywhere' }}>{o}</Button>
              ))}
            </Stack>
          )}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={0.8} sx={{ mt: 1, alignItems: { sm: 'flex-end' } }}>
            <TextField size="small" fullWidth multiline maxRows={6} label="Your answer" value={text}
              onChange={(e) => setText(e.target.value)}
              slotProps={{ htmlInput: { maxLength: 4000 } }} />
            <Button size="small" variant="contained" disabled={settle.isPending || !text.trim()}
              onClick={() => settle.mutate(text)} sx={{ flexShrink: 0 }}>Send answer</Button>
            <Button size="small" variant="outlined" disabled={settle.isPending}
              onClick={() => settle.mutate(null)} sx={{ flexShrink: 0 }}>Let it decide</Button>
          </Stack>
        </>
      ) : <Typography sx={{ mt: 0.8, fontSize: 12 }}>Answering takes the user role on {q.project_code}.</Typography>}
    </Box>
  )
}
