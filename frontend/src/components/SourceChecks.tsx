import { useState } from 'react'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Checkbox, Chip, Dialog, DialogActions, DialogContent,
  DialogTitle, FormControlLabel, LinearProgress, Link, Stack, Switch, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from './DataTable'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { openRepository, shortCommit, type RepositoryDetail } from '../lib/repositories'
import { push } from '../lib/route'
import { SEVERITY_COLOR } from '../lib/severity'
import {
  NEW_CHECK, RUN_LABEL, VERDICT_LABEL, estimateText, gaps, sourceChecksApi as api,
  type CheckRow, type Reported, type RunDetail, type RunRow,
} from '../lib/sourceChecks'

const ACTIVE = ['planning', 'running']
const when = (v: string) => new Date(v).toLocaleString()
const openFinding = (project: string, id: number) => push({ view: 'vulns', project, expand: String(id) })

const useRefresh = () => {
  const qc = useQueryClient()
  return () => qc.invalidateQueries({ predicate: (q) => /^(repositor|source-check)/.test(String(q.queryKey[0])) })
}

/** The "AI checks" tab of a repository. */
export function SourceChecks({ repo, write }: { repo: RepositoryDetail; write: boolean }) {
  const refresh = useRefresh()
  const [open, setOpen] = useState<'new' | 'checks' | null>(null)
  const [picked, setPicked] = useState<number | null>(null)
  const runs = useQuery({ queryKey: ['source-check-runs', repo.id], queryFn: () => api.runs(repo.id),
    refetchInterval: (q) => q.state.data?.some((r) => ACTIVE.includes(r.status)) ? 3000 : false })
  const id = picked ?? runs.data?.[0]?.id ?? null
  const row = runs.data?.find((r) => r.id === id)
  const run = useQuery({ queryKey: ['source-check-run', id], queryFn: () => api.run(id!), enabled: !!id && write,
    refetchInterval: row && ACTIVE.includes(row.status) ? 3000 : false })
  const busy = runs.data?.some((r) => [...ACTIVE, 'paused'].includes(r.status))
  return <Stack spacing={1.5} sx={{ p: 2, overflow: 'auto', flex: 1, minHeight: 0 }}>
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
      {write && <Button size="small" variant="contained" disabled={!repo.commit || !!repo.refusal || busy} onClick={() => setOpen('new')}>New run</Button>}
      <Button size="small" onClick={() => setOpen('checks')}>Choose checks</Button>
      <Typography variant="body2" color="text.secondary">A model reads the code for one kind of flaw at a time, then tries to
        disprove what it found. Nothing is sent to a target.</Typography>
    </Stack>
    {runs.error && <Alert severity="error">{runs.error.message}</Alert>}
    {runs.isSuccess && !runs.data.length && <Typography color="text.secondary">No AI checks have run on this repository.</Typography>}
    {(runs.data?.length ?? 0) > 1 && <TextField select size="small" label="Run" value={id ?? ''} sx={{ maxWidth: 420 }}
      slotProps={{ select: { native: true } }} onChange={(e) => setPicked(Number(e.target.value))}>
      {runs.data!.map((r) => <option key={r.id} value={r.id}>{when(r.created_at)}, {RUN_LABEL[r.status] ?? r.status}, commit {shortCommit(r.commit)}</option>)}
    </TextField>}
    {row && <Run key={row.id} repo={repo} run={run.data ?? row} write={write} refresh={refresh} />}
    {run.error && <Alert severity="error">{run.error.message}</Alert>}
    {open === 'new' && <NewRun repo={repo} onClose={() => setOpen(null)} onMade={(r) => { setPicked(r.id); setOpen(null); void refresh() }} />}
    {open === 'checks' && <ChecksDialog project={repo.project_code} onClose={() => setOpen(null)} />}
  </Stack>
}

function NewRun({ repo, onClose, onMade }: { repo: RepositoryDetail; onClose: () => void; onMade: (r: RunRow) => void }) {
  const [passes, setPasses] = useState('1')
  const [cap, setCap] = useState('')
  const [fresh, setFresh] = useState(false)
  const n = Number(passes), c = cap.trim() ? Number(cap.replace(/[,\s]/g, '')) : undefined
  const ok = Number.isInteger(n) && n >= 1 && n <= 5 && (c === undefined || (Number.isInteger(c) && c >= 10000))
  const m = useMutation({ mutationFn: () => api.estimate({ repository_id: repo.id, passes: n, token_cap: c, fresh }), onSuccess: onMade })
  return <Dialog open onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>New AI check run</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <Typography variant="body2">Oddjob first works out which checks apply and what they would cost. No model is asked
        anything until you start the run.</Typography>
      <TextField size="small" label="Passes" value={passes} onChange={(e) => setPasses(e.target.value)}
        helperText="1 to 5. More passes find more, and cost that many times as much." />
      <TextField size="small" label="Token limit" value={cap} onChange={(e) => setCap(e.target.value)}
        helperText="Empty uses the limit in Site Config, Repositories." />
      <FormControlLabel control={<Checkbox size="small" checked={fresh} onChange={(e) => setFresh(e.target.checked)} />}
        label="Read again files that have not changed since they were read" />
      {m.error && <Alert severity="error">{m.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={!ok || m.isPending} onClick={() => m.mutate()}>Estimate</Button></DialogActions>
  </Dialog>
}

function Run({ repo, run, write, refresh }: { repo: RepositoryDetail; run: RunRow | RunDetail; write: boolean; refresh: () => void }) {
  const start = useMutation({ mutationFn: () => api.start(run.id, run.estimate.tokens ?? 0), onSettled: refresh })
  const stop = useMutation({ mutationFn: () => api.stop(run.id), onSettled: refresh })
  const m = repo.source_model
  const name = [m.model ?? 'no model', ...m.fallbacks].join(', then ')
  const waiting = run.status === 'estimated' || run.status === 'paused'
  const e = run.estimate
  const detail = 'reported' in run ? run : null
  const left = run.coverage ? gaps(run.coverage, e) : []
  return <Stack spacing={1.5}>
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
      <Chip size="small" variant="outlined" label={RUN_LABEL[run.status] ?? run.status}
        color={run.status === 'done' ? 'success' : run.status === 'failed' ? 'error' : 'default'} />
      <Typography variant="body2" color="text.secondary">
        Commit {shortCommit(run.commit)}{run.changed_only && ', changed files only'}
        {run.tokens_used > 0 && `, ${run.tokens_used.toLocaleString()} tokens used`}{run.model && `, ${run.model}`}
        {run.confirmed_by && `, started by ${run.confirmed_by}`}</Typography>
      {write && [...ACTIVE, 'estimated', 'paused'].includes(run.status)
        && <Button size="small" disabled={stop.isPending} onClick={() => stop.mutate()}>{run.status === 'estimated' ? 'Discard' : 'Stop'}</Button>}
    </Stack>
    {run.detail && <Alert severity={run.status === 'failed' ? 'error' : 'info'}>{run.detail}</Alert>}
    {run.status === 'running' && <Box>
      <LinearProgress variant="determinate" value={run.conversations ? 100 * run.conversations_done / run.conversations : 0} />
      <Typography variant="caption">{run.conversations_done.toLocaleString()} of {run.conversations.toLocaleString()} conversations</Typography>
    </Box>}
    {waiting && <Alert severity={m.refusal ? 'error' : m.local ? 'info' : 'warning'} action={write && !m.refusal && !!e.conversations
      ? <Button size="small" variant="contained" disabled={start.isPending} onClick={() => start.mutate()}>{run.status === 'paused' ? 'Continue' : 'Start'}</Button> : undefined}>
      {estimateText(e, run.token_cap)}{' '}
      {m.refusal ?? (m.local ? `Source code will be read by your local model (${name}).`
        : `Source code from this repository will be sent to an outside model (${name}). Site Config, Agent can limit this to local models.`)}
    </Alert>}
    {(start.error || stop.error) && <Alert severity="error">{(start.error ?? stop.error)!.message}</Alert>}
    {run.coverage && <Alert severity={left.length ? 'warning' : 'success'}>
      Read {run.coverage.files_read.toLocaleString()} of {run.coverage.files_total.toLocaleString()} files
      {run.coverage.files_unchanged > 0 && `, and ${run.coverage.files_unchanged.toLocaleString()} more were read before and have not changed`}.
      {' '}{run.coverage.checks_finished} checks finished. {left.join(' ')}</Alert>}
    {!!run.coverage?.not_seen.length && <Alert severity="info">Not seen this time: {run.coverage.not_seen.map((v, i) =>
      <span key={v}>{i > 0 && ', '}<Link component="button" onClick={() => openFinding(repo.project_code, v)}>finding {v}</Link></span>)}.
      A model can miss what it found before, so these stay open.</Alert>}
    {detail && detail.rechecked.length > 0 && <Box>
      <Typography component="h3" variant="subtitle2">Checked again because the code changed</Typography>
      {detail.rechecked.map((r, i) => <Typography key={i} variant="body2">
        {r.vuln_id && <Link component="button" onClick={() => openFinding(repo.project_code, r.vuln_id!)}>Finding {r.vuln_id}</Link>}: {r.detail ?? r.status}</Typography>)}
    </Box>}
    {detail && detail.reported.map((r) => <Report key={r.id} repo={repo} run={detail} r={r} write={write} refresh={refresh} />)}
    {detail && run.status === 'done' && !detail.reported.length && <Typography color="text.secondary">Nothing was reported.</Typography>}
    {detail && detail.skipped.length > 0 && <Accordion disableGutters variant="outlined" slotProps={{ transition: { unmountOnExit: true } }}>
      <AccordionSummary>{detail.skipped.length} checks were skipped</AccordionSummary>
      <AccordionDetails>{detail.skipped.map((s) => <Typography key={s.slug} variant="body2">{s.name}: {s.why}</Typography>)}</AccordionDetails>
    </Accordion>}
  </Stack>
}

function Report({ repo, run, r, write, refresh }: { repo: RepositoryDetail; run: RunDetail; r: Reported; write: boolean; refresh: () => void }) {
  const file = useMutation({ mutationFn: () => api.file(run.id, r.id), onSuccess: refresh })
  return <Accordion disableGutters variant="outlined" slotProps={{ transition: { unmountOnExit: true } }}>
    <AccordionSummary><Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
      <Chip size="small" label={r.severity} sx={{ color: SEVERITY_COLOR[r.severity as keyof typeof SEVERITY_COLOR] }} variant="outlined" />
      <Chip size="small" label={r.verdict ? VERDICT_LABEL[r.verdict] : 'Not read a second time'} color={r.verdict === 'confirmed' ? 'success' : 'default'} variant="outlined" />
      <Typography>{r.title}</Typography>
      <Typography variant="body2" color="text.secondary">{r.file_path}:{r.line_number}</Typography>
    </Stack></AccordionSummary>
    <AccordionDetails><Stack spacing={1} sx={{ alignItems: 'flex-start' }}>
      <Box component="pre" sx={{ m: 0, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{r.quote}</Box>
      <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>{r.explanation}</Typography>
      {r.reason && <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>Second reading: {r.reason}</Typography>}
      {r.fix && <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>Suggested fix, not tested: {r.fix}</Typography>}
      <Typography variant="caption" color="text.secondary">Reported by {r.checks.join(', ')}
        {run.passes > 1 && `, in ${r.passes.length} of ${run.passes} passes`}{r.cvss_vector && `, ${r.cvss_vector}`}</Typography>
      <Stack direction="row" spacing={1}>
        <Button size="small" onClick={() => openRepository(repo.project_code, repo.id, r.file_path, r.line_number)}>View in repository</Button>
        {r.vuln_id ? <Button size="small" onClick={() => openFinding(repo.project_code, r.vuln_id!)}>Open finding {r.vuln_id}</Button>
          : write && run.commit === repo.commit && !ACTIVE.includes(run.status)
            && <Button size="small" disabled={file.isPending} onClick={() => file.mutate()}>File anyway</Button>}
      </Stack>
      {file.error && <Alert severity="error">{file.error.message}</Alert>}
    </Stack></AccordionDetails>
  </Accordion>
}

/** Every check a project can run: switch each one, add your own, review drafts. */
function ChecksDialog({ project, onClose }: { project: string; onClose: () => void }) {
  const qc = useQueryClient()
  const { roleOn } = useAuth()
  const admin = roleOn(project) === 'admin'
  const [editing, setEditing] = useState<string | null>(null)
  const again = () => qc.invalidateQueries({ queryKey: ['source-checks', project] })
  const q = useQuery({ queryKey: ['source-checks', project], queryFn: () => api.list(project) })
  const flip = useMutation({ mutationFn: (v: { slug: string; on: boolean }) => api.state(project, v.slug, v.on ? 'on' : 'off'), onSettled: again })
  const rows = (q.data?.items ?? []).map((c) => ({ ...c, id: c.slug }))
  const columns: ColumnDef<CheckRow>[] = [
    { field: 'state', headerName: 'On', width: 90, renderCell: ({ row }) => row.state === 'draft' ? 'Draft'
      : <Switch size="small" checked={row.state === 'on'} disabled={!admin || flip.isPending}
        slotProps={{ input: { 'aria-label': `Run ${row.name}` } }} onChange={(e) => flip.mutate({ slug: row.slug, on: e.target.checked })} /> },
    { field: 'name', headerName: 'Check', flex: 1, minWidth: 220, renderCell: ({ row }) =>
      <Link component="button" onClick={() => setEditing(row.slug)}>{row.name}</Link> },
    { field: 'description', headerName: 'Looks for', flex: 2, minWidth: 280 },
    { field: 'category', headerName: 'Category', width: 140 },
    { field: 'built_in', headerName: 'Added by', width: 140, valueGetter: (v, r) => v ? 'Built in' : r.created_by ?? '' },
  ]
  return <Dialog open onClose={onClose} maxWidth="lg" fullWidth>
    <DialogTitle>AI source checks in {project}</DialogTitle>
    <DialogContent sx={{ height: '70vh', display: 'flex', flexDirection: 'column' }}>
      {flip.error && <Alert severity="error">{flip.error.message}</Alert>}
      <DataTable rows={rows} columns={columns as ColumnDef[]} loading={q.isLoading} error={q.error} tableId="source-checks" />
      {q.data && <Typography variant="caption" color="text.secondary">Built-in checks are from {q.data.source.upstream} ({q.data.source.license}), commit {shortCommit(q.data.source.commit)}.</Typography>}
    </DialogContent>
    <DialogActions>{admin && <Button onClick={() => setEditing('')}>Add a check</Button>}<Button onClick={onClose}>Close</Button></DialogActions>
    {editing !== null && <CheckDialog project={project} slug={editing} admin={admin} onClose={() => { setEditing(null); void again() }} />}
  </Dialog>
}

/** One check: read a built-in one, write or review one of the project's own. */
export function CheckDialog({ project, slug, admin, onClose }: { project: string; slug: string; admin: boolean; onClose: () => void }) {
  const q = useQuery({ queryKey: ['source-check', project, slug], queryFn: () => api.get(project, slug), enabled: !!slug, refetchOnWindowFocus: false })
  const [typed, setTyped] = useState<string | null>(slug ? null : NEW_CHECK)
  const text = typed ?? q.data?.definition ?? ''
  const fixed = !admin || !!q.data?.built_in
  const save = useMutation({ mutationFn: () => api.save(project, text), onSuccess: onClose })
  const del = useMutation({ mutationFn: () => api.remove(project, slug), onSuccess: onClose })
  const error = q.error ?? save.error ?? del.error
  return <Dialog open onClose={onClose} maxWidth="md" fullWidth>
    <DialogTitle>{slug || 'Add a check'}</DialogTitle>
    <DialogContent><Stack spacing={1.5} sx={{ pt: 1 }}>
      {q.data?.state === 'draft' && <Alert severity="warning">A model drafted this. Read it, and make sure nothing in it says
        whose code it came from. It runs only after you save it.</Alert>}
      <TextField multiline minRows={14} maxRows={28} value={text} label="Check" onChange={(e) => setTyped(e.target.value)}
        slotProps={{ input: { readOnly: fixed, sx: { fontFamily: 'monospace', fontSize: 13 } } }} />
      {error && <Alert severity="error">{error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions>
      {slug && !fixed && <Button color="error" disabled={del.isPending} onClick={() => del.mutate()}>Delete</Button>}
      <Button onClick={onClose}>{fixed ? 'Close' : 'Cancel'}</Button>
      {!fixed && <Button variant="contained" disabled={!text.trim() || save.isPending} onClick={() => save.mutate()}>Save and switch on</Button>}
    </DialogActions>
  </Dialog>
}

/** "Make a check from this finding", on a finding read from source. */
export function DraftCheck({ project, vulnId }: { project: string; vulnId: number }) {
  const [slug, setSlug] = useState<string | null>(null)
  const m = useMutation({ mutationFn: () => api.draft(project, vulnId), onSuccess: (r) => setSlug(r.slug) })
  return <>
    <Button size="small" disabled={m.isPending} onClick={() => m.mutate()}>{m.isPending ? 'Drafting' : 'Make a check from this finding'}</Button>
    {m.error && <Alert severity="error">{m.error.message}</Alert>}
    {slug && <CheckDialog project={project} slug={slug} admin onClose={() => setSlug(null)} />}
  </>
}
