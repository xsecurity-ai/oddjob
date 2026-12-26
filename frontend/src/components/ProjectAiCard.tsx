import { useState } from 'react'
import {
  Alert, Button, MenuItem, Paper, Stack, TextField, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Project } from '../lib/api'
import { neon } from '../theme'

const text = (v: number | null | undefined) => (v ? String(v) : '')
const number = (v: string) => (v.trim() ? Math.max(0, Number(v)) || null : null)

/** Which named model connection the project runs on, and limits on its AI
 *  work. A person sets these; no model or API key can. */
export function ProjectAiCard({ project }: { project: Project }) {
  const qc = useQueryClient()
  const connections = useQuery({ queryKey: ['llm-connections'], queryFn: api.llmConnections })
  const [pin, setPin] = useState(text(project.llm_connection_id))
  const [jobs, setJobs] = useState(text(project.agent_max_jobs))
  const [tokens, setTokens] = useState(text(project.agent_token_limit))
  const [cost, setCost] = useState(text(project.agent_cost_limit))
  const save = useMutation({
    mutationFn: () => api.updateProject(project.code, {
      llm_connection_id: number(pin), agent_max_jobs: number(jobs),
      agent_token_limit: number(tokens), agent_cost_limit: number(cost),
    }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['project'] }),
  })
  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2.5, borderColor: alpha(neon.purple, 0.35) }}>
      <Typography variant="subtitle2" sx={{ mb: 1.5 }}>AI work</Typography>
      {save.error && <Alert severity="error" sx={{ mb: 1 }}>{(save.error as Error).message}</Alert>}
      <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: 'wrap', alignItems: 'flex-start' }}>
        <TextField select size="small" label="Model connection" value={pin} sx={{ minWidth: 240 }}
          helperText="Pinned: this one and no other."
          onChange={(e) => setPin(e.target.value)}>
          <MenuItem value="">Not pinned</MenuItem>
          {(connections.data ?? []).map((c) => (
            <MenuItem key={c.id} value={String(c.id)}>
              {c.name} ({c.model}){c.enabled ? '' : ', off'}
            </MenuItem>
          ))}
        </TextField>
        <TextField size="small" type="number" label="Parallel jobs" value={jobs} sx={{ width: 150 }}
          onChange={(e) => setJobs(e.target.value)} />
        <TextField size="small" type="number" label="Tokens per 30 days" value={tokens} sx={{ width: 190 }}
          onChange={(e) => setTokens(e.target.value)} />
        <TextField size="small" type="number" label="Cost per 30 days" value={cost} sx={{ width: 170 }}
          onChange={(e) => setCost(e.target.value)} />
        <Button size="small" variant="outlined" disabled={save.isPending} sx={{ mt: 0.5 }}
          onClick={() => save.mutate()}>Save</Button>
      </Stack>
      <Typography sx={{ fontSize: 11, color: neon.muted, mt: 1 }}>
        Empty means no limit of the project's own; the site's limits still apply.
      </Typography>
    </Paper>
  )
}
