import { useState } from 'react'
import { Alert, Box, Button, Chip, CircularProgress, Link, Stack, Tab, Tabs, TextField, Typography } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { humanBytes } from '../lib/evidence'
import { DataTable } from './DataTable'
import { DeleteRepositoryDialog, EditRepositoryDialog, PullDialog, ScanDialog, TestFromSourceDialog } from './RepositoryDialogs'
import { RepositoryFiles } from './RepositoryFiles'
import { SourceChecks } from './SourceChecks'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import {
  ACCESS_LABEL, PROVIDER_LABEL, SCANNER_LABEL, STATUS_LABEL, openRepository, repositoriesApi, shortCommit,
  type Dependency, type Lead, type PullRow, type RepoFinding, type RepositoryDetail, type ScanRow,
} from '../lib/repositories'
import { parse, push, replace, useRouteParam, useTab } from '../lib/route'
import { SEVERITY_COLOR } from '../lib/severity'
import { TRIAGE_LABEL } from '../lib/triage'

const RANK = ['critical', 'high', 'medium', 'low', 'info']
const TABS = ['summary', 'files', 'findings', 'checks', 'suggestions', 'dependencies', 'history'] as const
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')
const place = (path: string | null, line: number | null) => (path ? `${path}${line ? `:${line}` : ''}` : '')

export function RepositoryDetails({ id, onClose }: { id: number; onClose: () => void }) {
  const { canWrite } = useAuth()
  const [tab, setTab] = useTab(TABS, 'summary', useRouteParam('tab'))
  const [dialog, setDialog] = useState<'pull' | 'scan' | 'edit' | 'delete' | 'test' | null>(null)
  const q = useQuery({ queryKey: ['repository', id], queryFn: () => repositoriesApi.get(id), retry: false,
    refetchInterval: (x) => ['queued', 'pulling'].includes(x.state.data?.status ?? '')
      || x.state.data?.scans.some((s) => ['queued', 'running'].includes(s.status)) ? 4000 : false })
  const repo = q.data
  if (!repo) return <Stack sx={{ alignItems: 'flex-start', p: 1 }}>
    <Button size="small" onClick={onClose}>Back to repositories</Button>
    {q.isLoading ? <CircularProgress size={20} sx={{ m: 2 }} /> : <Alert severity="error">{q.error?.message ?? 'Not found'}</Alert>}
  </Stack>
  const write = canWrite(repo.project_code)
  const busy = ['queued', 'pulling'].includes(repo.status)
  // The files are readable with write access only: source carries secrets.
  const tabs = TABS.filter((t) => t !== 'files' || write)
  const shown = tabs.includes(tab) ? tab : 'summary'
  const title = [repo.owner, repo.name].filter(Boolean).join('/')
  return <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    <Stack direction="row" sx={{ px: 1, py: 0.5, gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
      <Button size="small" onClick={onClose}>Back to repositories</Button>
      <Typography component="h2" sx={{ fontSize: 16 }}>{title}</Typography>
      <Chip size="small" label={STATUS_LABEL[repo.status] ?? repo.status} icon={busy ? <CircularProgress size={12} /> : undefined}
        color={repo.status === 'failed' ? 'error' : repo.status === 'ready' ? 'success' : 'default'} variant="outlined" />
      {repo.commit && <Typography variant="caption" color="text.secondary">{repo.provider === 'upload' ? 'archive' : 'commit'} {shortCommit(repo.commit)}</Typography>}
      <Box sx={{ flex: 1 }} />
      {write && <>
        {repo.provider !== 'upload' && <Button size="small" variant="outlined" disabled={busy || !!repo.refusal} onClick={() => setDialog('pull')}>
          {repo.commit ? 'Pull again' : 'Pull'}</Button>}
        <Button size="small" variant="outlined" disabled={!repo.commit || !!repo.refusal} onClick={() => setDialog('scan')}>Scan</Button>
        <Button size="small" variant="outlined" disabled={!repo.commit || !!repo.refusal} onClick={() => setDialog('test')}>Test from source</Button>
        <Button size="small" onClick={() => setDialog('edit')}>Edit</Button>
        <Button size="small" color="error" onClick={() => setDialog('delete')}>Delete</Button>
      </>}
    </Stack>
    {repo.refusal && <Authorize repo={repo} write={write} />}
    {repo.status_detail && <Alert severity={repo.status === 'failed' ? 'error' : 'warning'}>{repo.status_detail}</Alert>}
    <Tabs value={shown} onChange={(_, t) => setTab(t)} variant="scrollable" sx={{ minHeight: 36, borderBottom: 1, borderColor: 'divider' }}>
      {tabs.map((t) => <Tab key={t} value={t} sx={{ minHeight: 36 }} label={t === 'checks' ? 'AI checks' : t[0].toUpperCase() + t.slice(1)} />)}
    </Tabs>
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column', overflow: shown === 'summary' ? 'auto' : 'hidden' }}>
      {shown === 'summary' && <Summary repo={repo} write={write} />}
      {shown === 'files' && (repo.commit ? <RepositoryFiles repo={repo} />
        : <Typography color="text.secondary" sx={{ p: 2 }}>Pull this repository to browse its files.</Typography>)}
      {shown === 'findings' && <Findings repo={repo} />}
      {shown === 'checks' && <SourceChecks repo={repo} write={write} />}
      {shown === 'suggestions' && <Suggestions repo={repo} write={write} />}
      {shown === 'dependencies' && <Dependencies repo={repo} />}
      {shown === 'history' && <History repo={repo} />}
    </Box>
    {dialog === 'pull' && <PullDialog repo={repo} onClose={() => setDialog(null)} />}
    {dialog === 'scan' && <ScanDialog repo={repo} onClose={() => setDialog(null)} />}
    {dialog === 'test' && <TestFromSourceDialog repo={repo} onClose={() => setDialog(null)} />}
    {dialog === 'edit' && <EditRepositoryDialog repo={repo} onClose={() => setDialog(null)} />}
    {dialog === 'delete' && <DeleteRepositoryDialog repo={repo} onClose={() => setDialog(null)} onDeleted={onClose} />}
  </Box>
}

const useRefresh = () => {
  const qc = useQueryClient()
  return () => qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith('repositor') })
}

function Authorize({ repo, write }: { repo: RepositoryDetail; write: boolean }) {
  const refresh = useRefresh()
  const m = useMutation({ mutationFn: () => repositoriesApi.authorize(repo.id), onSuccess: refresh })
  return <Alert severity="warning" action={write && repo.confirmable
    ? <Button size="small" disabled={m.isPending} onClick={() => m.mutate()}>I confirm it is authorized</Button> : undefined}>
    {repo.refusal} {repo.confirmable && 'Confirm only if the client owns it or has agreed to this. Your name and the time are recorded.'}
    {m.error && ` ${m.error.message}`}
  </Alert>
}

function Summary({ repo, write }: { repo: RepositoryDetail; write: boolean }) {
  const refresh = useRefresh()
  const [host, setHost] = useState('')
  const link = useMutation({ mutationFn: () => repositoriesApi.link(repo.id, { host: host.trim() }),
    onSuccess: () => { setHost(''); void refresh() } })
  const unlink = useMutation({ mutationFn: (id: number) => repositoriesApi.unlink(repo.id, id), onSuccess: refresh })
  const skipped = Object.entries(repo.skipped)
  const facts: [string, React.ReactNode][] = [
    ['Provider', PROVIDER_LABEL[repo.provider] ?? repo.provider],
    ['Address', repo.web_url ? <Link href={repo.web_url} target="_blank" rel="noopener noreferrer">{repo.url}</Link> : repo.url || '—'],
    ['Access', ACCESS_LABEL[repo.access] ?? repo.access], ['Visibility', repo.visibility],
    ['Credential', repo.credential ? (repo.credential === 'token' ? 'Access token, stored' : 'Deploy key, stored') : 'None'],
    ['Authorized', repo.authorized_at ? `${repo.authorized_basis === 'scope' ? 'In scope' : 'Confirmed'}, ${repo.authorized_by ?? ''} ${when(repo.authorized_at)}` : 'Not yet'],
    ['Default branch', repo.default_branch ?? '—'], ['Pulled branch, tag or commit', repo.ref ?? 'Default branch'],
    ['History', repo.full_history ? `Full (${(repo.commits ?? 0).toLocaleString()} commits)` : 'Latest commit only'],
    ['Last pulled', when(repo.pulled_at)],
    ['Standing order', repo.scanned_automatically ? 'Scan repositories is on' : 'Scan repositories is off'],
    ['Size', repo.commit ? `${repo.file_count.toLocaleString()} files, ${humanBytes(repo.size_bytes)}` : '—'],
    ...(skipped.length ? [['Left out', skipped.map(([k, n]) => `${k}: ${n}`).join(', ')] as [string, string]] : []),
  ]
  return <Stack spacing={2} sx={{ p: 2, maxWidth: 1000 }}>
    <Box component="dl" sx={{ m: 0, display: 'grid', gridTemplateColumns: 'max-content 1fr', columnGap: 3, rowGap: 0.75, '& dd': { m: 0, overflowWrap: 'anywhere' }, '& dt': { color: 'text.secondary' } }}>
      {facts.map(([k, v]) => <Box key={k} sx={{ display: 'contents' }}><dt>{k}</dt><dd>{v}</dd></Box>)}
    </Box>
    {repo.notes && <Typography sx={{ whiteSpace: 'pre-wrap' }}>{repo.notes}</Typography>}
    <Box>
      <Typography component="h3" variant="subtitle2">Linked targets and software</Typography>
      {!repo.links.length && <Typography variant="body2" color="text.secondary">Nothing is linked. Link the target that runs this code.</Typography>}
      {repo.links.map((l) => <Stack key={l.id} direction="row" sx={{ alignItems: 'center', gap: 1 }}>
        {l.host ? <Link component="button" onClick={() => push({ view: 'targets', project: repo.project_code, host: l.host! })}>{l.host}</Link>
          : <Typography>{l.software}</Typography>}
        {write && <Button size="small" disabled={unlink.isPending} onClick={() => unlink.mutate(l.id)}>Unlink</Button>}
      </Stack>)}
      {write && <Stack component="form" direction="row" spacing={1} sx={{ mt: 1 }} onSubmit={(e) => { e.preventDefault(); link.mutate() }}>
        <TextField size="small" label="Target host" value={host} onChange={(e) => setHost(e.target.value)} />
        <Button type="submit" size="small" disabled={!host.trim() || link.isPending}>Link target</Button>
      </Stack>}
      {(link.error ?? unlink.error) && <Alert severity="error">{(link.error ?? unlink.error)!.message}</Alert>}
    </Box>
  </Stack>
}

function Findings({ repo }: { repo: RepositoryDetail }) {
  const q = useQuery({ queryKey: ['repository-findings', repo.id], queryFn: () => repositoriesApi.findings(repo.id) })
  const columns: ColumnDef<RepoFinding>[] = [
    { field: 'severity', headerName: 'Severity', width: 105, sortComparator: (a, b) => RANK.indexOf(a) - RANK.indexOf(b),
      renderCell: ({ row }) => <span style={{ color: SEVERITY_COLOR[row.severity] }}>{row.severity}</span> },
    { field: 'title', headerName: 'Finding', flex: 1, minWidth: 260 },
    { field: 'file_path', headerName: 'Location', flex: 1, minWidth: 220, valueGetter: (_v, r) => place(r.file_path, r.line_number),
      renderCell: ({ row, value }) => row.file_path ? <Link component="button" onClick={(e) => {
        e.stopPropagation()
        openRepository(repo.project_code, repo.id, row.file_path, row.line_number)
      }}>{value}</Link> : '—' },
    { field: 'repo_commit', headerName: 'Commit', width: 115, valueGetter: (v) => shortCommit(v) },
    { field: 'triage', headerName: 'Triage', width: 230, valueGetter: (v, r) =>
      (TRIAGE_LABEL[v] ?? v) + (r.recheck_commit ? ' (code changed, check again)' : '') },
    { field: 'scanner', headerName: 'Tool', width: 120 },
  ]
  return <DataTable rows={q.data ?? []} columns={columns as ColumnDef[]} loading={q.isLoading} error={q.error} tableId="repository-findings"
    initialSort={{ field: 'severity', sort: 'asc' }} onRowClick={(r: RepoFinding) => push({ ...parse(window.location.pathname), finding: r.id })} />
}

function Suggestions({ repo, write }: { repo: RepositoryDetail; write: boolean }) {
  const refresh = useRefresh()
  const q = useQuery({ queryKey: ['repository-leads', repo.id], queryFn: () => repositoriesApi.leads(repo.id) })
  const act = useMutation({ mutationFn: (x: { id: number; action: 'link' | 'queue' | 'dismiss' | 'reset' }) =>
    repositoriesApi.lead(repo.id, x.id, x.action), onSuccess: refresh })
  const KIND: Record<string, string> = { route: 'Route', host: 'Host', spec: 'API description' }
  const STATE: Record<string, string> = { new: 'New', linked: 'Linked', queued: 'Queued', dismissed: 'Dismissed' }
  const columns: ColumnDef<Lead>[] = [
    { field: 'kind', headerName: 'Kind', width: 130, valueGetter: (v) => KIND[v] ?? v },
    { field: 'value', headerName: 'Value', flex: 1, minWidth: 260, valueGetter: (v, r) => (r.kind === 'route' && r.detail ? `${r.detail} ${v}` : v) },
    { field: 'scope', headerName: 'Scope', width: 120, valueGetter: (v) => (v === 'in' ? 'In scope' : v === 'out' ? 'Not in scope' : '') },
    { field: 'file_path', headerName: 'Found in', flex: 1, minWidth: 220, valueGetter: (_v, r) => place(r.file_path, r.line_number),
      renderCell: ({ row, value }) => write ? <Link component="button" onClick={() =>
        openRepository(repo.project_code, repo.id, row.file_path, row.line_number)}>{value}</Link> : value },
    { field: 'state', headerName: 'State', width: 110, valueGetter: (v) => STATE[v] ?? v },
    ...(write ? [{ field: 'actions', headerName: 'Actions', width: 230, sortable: false, filterable: false, valueGetter: () => '',
      renderCell: ({ row }: { row: Lead }) => <Stack direction="row">
        {row.state === 'new' ? <>
          {row.target_id && <Button size="small" onClick={() => act.mutate({ id: row.id, action: 'link' })}>Link</Button>}
          <Button size="small" onClick={() => act.mutate({ id: row.id, action: 'queue' })}>Queue</Button>
          <Button size="small" onClick={() => act.mutate({ id: row.id, action: 'dismiss' })}>Dismiss</Button>
        </> : <Button size="small" onClick={() => act.mutate({ id: row.id, action: 'reset' })}>Undo</Button>}
      </Stack> } satisfies ColumnDef<Lead>] : []),
  ]
  return <>
    <Typography variant="body2" color="text.secondary" sx={{ px: 1, py: 0.5 }}>What the code says it serves and talks to.
      Nothing here is added as a target or tested on its own, and a host that is not in scope stays out.</Typography>
    {act.error && <Alert severity="error">{act.error.message}</Alert>}
    <DataTable rows={q.data ?? []} columns={columns as ColumnDef[]} loading={q.isLoading} error={q.error} tableId="repository-leads" />
  </>
}

const dependencyColumns: ColumnDef<Dependency>[] = [
  { field: 'name', headerName: 'Package', flex: 1, minWidth: 220 },
  { field: 'version', headerName: 'Version', width: 140 },
  { field: 'ecosystem', headerName: 'Ecosystem', width: 120 },
  { field: 'advisories', headerName: 'Known vulnerabilities', flex: 1, minWidth: 220,
    valueGetter: (v: string[] | null) => (v == null ? 'Not checked' : v.length ? v.join(', ') : 'None known') },
  { field: 'file_path', headerName: 'Listed in', flex: 1, minWidth: 200 },
]
function Dependencies({ repo }: { repo: RepositoryDetail }) {
  const q = useQuery({ queryKey: ['repository-dependencies', repo.id], queryFn: () => repositoriesApi.dependencies(repo.id) })
  return <DataTable rows={q.data ?? []} columns={dependencyColumns as ColumnDef[]} loading={q.isLoading} error={q.error}
    tableId="repository-dependencies" initialSort={{ field: 'name', sort: 'asc' }} />
}

interface Event { id: string; at: string; what: string; status: string; commit: string | null; result: string; by: string | null }
const pullEvent = (p: PullRow): Event => ({ id: `p${p.id}`, at: p.created_at, status: p.status, commit: p.commit, by: p.requested_by,
  what: p.via === 'upload' ? 'Upload' : `Pull from ${p.via === 'server' ? 'this server' : `Ghost ${p.source ?? ''}`}${p.source_ip ? ` (${p.source_ip})` : ''}`,
  result: p.error ?? (p.changed_files != null ? `${p.changed_files.toLocaleString()} files changed since ${shortCommit(p.previous_commit)}` : '') })
const scanEvent = (s: ScanRow): Event => ({ id: `s${s.id}`, at: s.created_at, status: s.status, commit: s.commit, by: s.requested_by,
  what: `${SCANNER_LABEL[s.tool] ?? s.tool}${s.changed_only ? ', changed files' : ''}${s.history ? ', with history' : ''}`,
  result: [s.findings != null ? `${s.findings} findings, ${s.new_findings ?? 0} new, ${s.files ?? 0} files read` : '', s.detail ?? ''].filter(Boolean).join('. ') })
const historyColumns: ColumnDef<Event>[] = [
  { field: 'at', headerName: 'When', width: 190, type: 'dateTime', renderCell: ({ row }) => when(row.at) },
  { field: 'what', headerName: 'What', flex: 1, minWidth: 240 },
  { field: 'status', headerName: 'Status', width: 110, valueGetter: (v: string) => v[0].toUpperCase() + v.slice(1) },
  { field: 'commit', headerName: 'Commit', width: 115, valueGetter: (v) => shortCommit(v) },
  { field: 'result', headerName: 'Result', flex: 2, minWidth: 260 },
  { field: 'by', headerName: 'Asked by', width: 130 },
]
function History({ repo }: { repo: RepositoryDetail }) {
  return <DataTable rows={[...repo.pulls.map(pullEvent), ...repo.scans.map(scanEvent)]} columns={historyColumns as ColumnDef[]}
    tableId="repository-history" initialSort={{ field: 'at', sort: 'desc' }} />
}

/** Leaving the detail view clears everything that belonged to it. */
export const closeRepository = () => replace({ ...parse(window.location.pathname), expand: undefined, tab: undefined,
  repoFile: undefined, repoLine: undefined })
