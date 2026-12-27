import { useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, Link, Stack, Tab, Tabs,
  TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '../lib/auth'
import {
  BINARY_STATUS, PAGE, binariesApi, whyNot, working, type BinaryDetail, type BinaryRow, type Call, type Fn,
} from '../lib/binaries'
import type { ColumnDef } from '../lib/columns'
import { humanBytes } from '../lib/evidence'
import { highlight, type TokenKind } from '../lib/highlight'
import { push } from '../lib/route'
import { neon, themed } from '../theme'
import { DataTable } from './DataTable'

const MONO = `'Share Tech Mono', monospace`
const COLOR: Record<TokenKind, string | undefined> = themed(() => ({
  text: undefined, comment: neon.muted, string: neon.green, number: neon.yellow, keyword: neon.cyan,
}))
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')
const open = (project: string, id?: number) =>
  push({ view: 'repositories', project, tab: 'binaries', expand: id ? String(id) : undefined })

const columns: ColumnDef<BinaryRow>[] = [
  { field: 'name', headerName: 'File', flex: 1, minWidth: 220 },
  { field: 'size', headerName: 'Size', width: 110, type: 'number', renderCell: ({ row }) => humanBytes(row.size) },
  { field: 'status', headerName: 'Status', width: 130, valueGetter: (v) => BINARY_STATUS[v as BinaryRow['status']] ?? v },
  { field: 'sha256', headerName: 'SHA-256', width: 180, valueGetter: (v) => String(v).slice(0, 16) },
  { field: 'created_by', headerName: 'Added by', width: 140 },
  { field: 'created_at', headerName: 'Added', width: 185, type: 'dateTime', renderCell: ({ row }) => when(row.created_at) },
]

const useRefresh = () => {
  const qc = useQueryClient()
  return () => qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith('binar') })
}

/** Programs people collected, and what Ghidra made of them. */
export function Binaries({ project, id }: { project: string; id: number | null }) {
  return id ? <Details key={id} project={project} id={id} /> : <List project={project} />
}

function List({ project }: { project: string }) {
  const { canWrite } = useAuth()
  const refresh = useRefresh()
  const input = useRef<HTMLInputElement>(null)
  const q = useQuery({ queryKey: ['binaries', project], queryFn: () => binariesApi.list(project) })
  const add = useMutation({ mutationFn: (f: File) => binariesApi.upload(project, f),
    onSuccess: (b) => { void refresh(); open(project, b.id) } })
  const why = q.data && whyNot(q.data.worker)
  return <>
    {why && <Alert severity="info">{why}</Alert>}
    {add.error && <Alert severity="error">{add.error.message}</Alert>}
    <DataTable rows={q.data?.items ?? []} columns={columns as ColumnDef[]} loading={q.isLoading} error={q.error} tableId="binaries" project={project}
      onRowClick={(r: BinaryRow) => open(project, r.id)}
      extraActions={canWrite(project) && <>
        <input ref={input} type="file" hidden aria-label="Program file" onChange={(e) => {
          const f = e.target.files?.[0]
          if (f) add.mutate(f)
          e.target.value = ''
        }} />
        <Button size="small" variant="outlined" disabled={add.isPending} onClick={() => input.current?.click()}>
          {add.isPending ? 'Uploading…' : 'Add binary'}</Button>
      </>} />
  </>
}

const TABS = { functions: 'Functions', strings: 'Strings', overview: 'Overview' } as const

function Details({ project, id }: { project: string; id: number }) {
  const { canWrite } = useAuth()
  const qc = useQueryClient()
  const refresh = useRefresh()
  const [tab, setTab] = useState<keyof typeof TABS>('functions')
  const [asking, setAsking] = useState(false)
  const q = useQuery({ queryKey: ['binary', id], queryFn: () => binariesApi.get(id), retry: false,
    refetchInterval: (x) => (working(x.state.data?.status) ? 4000 : false) })
  const run = useMutation({ mutationFn: (again: boolean) => binariesApi.analyze(id, again), onSuccess: refresh })
  const b = q.data
  const back = <Button size="small" onClick={() => open(project)}>Back to binaries</Button>
  if (!b) return <Stack sx={{ alignItems: 'flex-start', p: 1 }}>{back}
    {q.isLoading ? <CircularProgress size={20} sx={{ m: 2 }} /> : <Alert severity="error">{q.error?.message ?? 'Not found'}</Alert>}</Stack>
  const write = canWrite(b.project_code)
  const why = whyNot(b.worker)
  return <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    <Stack direction="row" sx={{ px: 1, py: 0.5, gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
      {back}
      <Typography component="h2" sx={{ fontSize: 16, overflowWrap: 'anywhere' }}>{b.name}</Typography>
      <Chip size="small" variant="outlined" label={BINARY_STATUS[b.status]} icon={working(b.status) ? <CircularProgress size={12} /> : undefined}
        color={b.status === 'failed' ? 'error' : b.status === 'done' ? 'success' : 'default'} />
      <Typography variant="caption" color="text.secondary">{humanBytes(b.size)}</Typography>
      <Box sx={{ flex: 1 }} />
      {write && <>
        <Button size="small" variant="outlined" disabled={!!why || working(b.status) || run.isPending}
          onClick={() => run.mutate(b.status === 'done')}>{b.status === 'done' ? 'Analyze again' : 'Analyze'}</Button>
        <Button size="small" component="a" href={binariesApi.download(id)}>Download</Button>
        <Button size="small" color="error" onClick={() => setAsking(true)}>Delete</Button>
      </>}
    </Stack>
    {why && b.status !== 'done' && <Alert severity="info">{why}</Alert>}
    {run.error && <Alert severity="error">{run.error.message}</Alert>}
    {b.detail && <Alert severity="error">{b.detail}</Alert>}
    {b.status === 'queued' && <Note>Waiting for the Ghidra worker.</Note>}
    {b.status === 'running' && <Note>Ghidra is reading this file. A large one takes many minutes.</Note>}
    {b.status === 'new' && <Note>Analyze it to see its functions as C. The file is never run.</Note>}
    {b.status === 'done' && !write && <Note>Reading decompiled code needs write access to this project.</Note>}
    {b.status === 'done' && write && <>
      <Tabs value={tab} onChange={(_, t) => setTab(t)} aria-label="Analysis" sx={{ minHeight: 36, borderBottom: 1, borderColor: 'divider' }}>
        {Object.entries(TABS).map(([k, v]) => <Tab key={k} value={k} label={v} sx={{ minHeight: 36 }} />)}
      </Tabs>
      {tab === 'functions' && <Functions key={b.finished_at} b={b} />}
      {tab === 'strings' && <Strings b={b} />}
      {tab === 'overview' && <Summary b={b} />}
    </>}
    {asking && <Remove b={b} onClose={() => setAsking(false)} onDone={() => { open(project); void qc.invalidateQueries({ queryKey: ['binaries'] }) }} />}
  </Box>
}

const Note = ({ children }: { children: React.ReactNode }) =>
  <Typography color="text.secondary" sx={{ p: 2 }}>{children}</Typography>

function Remove({ b, onClose, onDone }: { b: BinaryDetail; onClose: () => void; onDone: () => void }) {
  const m = useMutation({ mutationFn: () => binariesApi.remove(b.id), onSuccess: onDone })
  return <Dialog open onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>Delete {b.name}?</DialogTitle>
    <DialogContent>
      <Typography variant="body2">This removes the file and its analysis for good. It does not go to the trash.</Typography>
      {m.error && <Alert severity="error">{m.error.message}</Alert>}
    </DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button color="error" variant="contained" disabled={m.isPending} onClick={() => m.mutate()}>Delete</Button></DialogActions>
  </Dialog>
}

/** A search box that asks the server on Enter, and how many to show. */
function useSearch() {
  const [text, setText] = useState('')
  const [q, setQ] = useState('')
  const [limit, setLimit] = useState(PAGE)
  const go = (v: string) => { setQ(v); setLimit(PAGE) }
  const box = (label: string) => <Box component="form" sx={{ p: 1 }} onSubmit={(e) => { e.preventDefault(); go(text.trim()) }}>
    <TextField size="small" fullWidth label={label} value={text} helperText="Press Enter."
      onChange={(e) => { setText(e.target.value); if (!e.target.value) go('') }} />
  </Box>
  const more = (shown: number, matched: number) => <Stack direction="row" sx={{ px: 1, gap: 1, alignItems: 'center' }}>
    <Typography variant="caption" color="text.secondary">{shown.toLocaleString()} of {matched.toLocaleString()}</Typography>
    {shown < matched && (limit < 500 ? <Button size="small" onClick={() => setLimit(500)}>Show more</Button>
      : <Typography variant="caption" color="text.secondary">Search to narrow it.</Typography>)}
  </Stack>
  return { q, limit, box, more }
}

function Functions({ b }: { b: BinaryDetail }) {
  const s = useSearch()
  const [at, setAt] = useState<string | null>(null)
  const q = useQuery({ queryKey: ['binary-functions', b.id, b.finished_at, s.q, s.limit], queryFn: () => binariesApi.functions(b.id, s.q, s.limit) })
  return <Box sx={{ display: 'flex', flex: 1, minHeight: 0 }}>
    <Box sx={{ width: 340, flexShrink: 0, borderRight: 1, borderColor: 'divider', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
      {s.box('Search names and addresses')}
      {q.error && <Alert severity="error">{q.error.message}</Alert>}
      {q.isLoading && <CircularProgress size={18} sx={{ m: 1 }} />}
      {q.data && s.more(q.data.items.length, q.data.matched)}
      <Box component="nav" aria-label="Functions" sx={{ flex: 1, overflow: 'auto', pb: 1 }}>
        {q.data?.items.map((f: Fn) => <Box component="button" key={f.address} title={f.name} onClick={() => setAt(f.address)}
          aria-current={f.address === at ? 'true' : undefined} sx={{
            display: 'block', width: '100%', border: 0, px: 1, py: 0.35, textAlign: 'left', cursor: 'pointer', fontFamily: MONO, fontSize: 12.5,
            color: f.decompiled ? 'text.primary' : 'text.secondary', bgcolor: 'transparent', overflow: 'hidden', textOverflow: 'ellipsis',
            whiteSpace: 'nowrap', '&:hover, &:focus-visible': { bgcolor: 'action.hover' }, '&[aria-current]': { bgcolor: 'action.selected' } }}>
          {f.name}<Box component="span" sx={{ display: 'block', color: 'text.secondary', fontSize: 11 }}>
            {f.address} · {f.size.toLocaleString()} bytes · {f.callers} {f.callers === 1 ? 'caller' : 'callers'}</Box>
        </Box>)}
      </Box>
    </Box>
    {at ? <Code key={at} b={b} at={at} go={setAt} /> : <Note>Choose a function.</Note>}
  </Box>
}

function Code({ b, at, go }: { b: BinaryDetail; at: string; go: (a: string) => void }) {
  const [start, setStart] = useState(1)
  const q = useQuery({ queryKey: ['binary-code', b.id, b.finished_at, at, start], queryFn: () => binariesApi.code(b.id, at, start), retry: false })
  const d = q.data
  const lines = useMemo(() => highlight((d?.code ?? '').split('\n'), 'x.c'), [d])
  const calls = (label: string, of?: Call[]) => !!of?.length && <Typography variant="caption" component="div" sx={{ maxHeight: 60, overflow: 'auto' }}>
    {label}: {of.map((c, i) => <span key={i}>{i > 0 && ', '}{c.address
      ? <Link component="button" variant="caption" onClick={() => go(c.address!)}>{c.name}</Link> : c.name}</span>)}</Typography>
  return <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    {q.isLoading && <CircularProgress size={20} sx={{ m: 2 }} />}
    {q.error && <Alert severity="error">{q.error.message}</Alert>}
    {d && <Box sx={{ px: 1, py: 0.5, borderBottom: 1, borderColor: 'divider' }}>
      <Stack direction="row" sx={{ gap: 1, alignItems: 'center' }}>
        <Typography component="h3" sx={{ fontFamily: MONO, fontSize: 13, flex: 1, overflowWrap: 'anywhere' }}>{d.name} · {d.address}</Typography>
        {start > 1 && <Button size="small" onClick={() => setStart(1)}>First lines</Button>}
        {d.next_start && <Button size="small" onClick={() => setStart(d.next_start!)}>More lines</Button>}
      </Stack>
      {calls('Called by', d.called_by)}
      {calls('Calls', d.calls)}
    </Box>}
    {d?.note && <Note>{d.note}</Note>}
    {d?.code != null && <Box component="pre" tabIndex={0} role="region" aria-label={`Decompiled ${d.name}`}
      sx={{ m: 0, p: 1, flex: 1, minHeight: 0, overflow: 'auto', fontFamily: MONO, fontSize: 12.5, lineHeight: 1.55 }}>
      {lines.map((l, i) => <div key={i}>{l.length ? l.map((t, j) => <Box component="span" key={j} sx={{ color: COLOR[t.kind] }}>{t.text}</Box>) : ' '}</div>)}
    </Box>}
  </Box>
}

function Strings({ b }: { b: BinaryDetail }) {
  const s = useSearch()
  const q = useQuery({ queryKey: ['binary-strings', b.id, b.finished_at, s.q, s.limit], queryFn: () => binariesApi.strings(b.id, s.q, s.limit) })
  return <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
    {s.box('Search strings')}
    {q.error && <Alert severity="error">{q.error.message}</Alert>}
    {q.data && s.more(q.data.items.length, q.data.matched)}
    <Box tabIndex={0} role="region" aria-label="Strings" sx={{ flex: 1, overflow: 'auto', px: 1, pb: 1, fontFamily: MONO, fontSize: 12.5 }}>
      {q.data?.items.map((r, i) => <Box key={i} sx={{ display: 'flex', gap: 2 }}>
        <Box component="span" sx={{ color: 'text.secondary' }}>{r.address}</Box>
        <Box component="span" sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{r.text}</Box>
      </Box>)}
    </Box>
  </Box>
}

function Summary({ b }: { b: BinaryDetail }) {
  const q = useQuery({ queryKey: ['binary-overview', b.id, b.finished_at], queryFn: () => binariesApi.overview(b.id) })
  const o = q.data
  if (!o) return q.error ? <Alert severity="error">{q.error.message}</Alert> : <CircularProgress size={20} sx={{ m: 2 }} />
  const list = (rows: string[], total: number) => rows.length
    ? <Box sx={{ maxHeight: 180, overflow: 'auto', fontFamily: MONO, fontSize: 12.5, whiteSpace: 'pre-wrap' }}>
      {rows.join('\n')}{total > rows.length && `\n… ${(total - rows.length).toLocaleString()} more`}</Box> : 'None'
  const facts: [string, React.ReactNode][] = [
    ['Format', o.format], ['Architecture', o.arch], ['Compiler', o.compiler || 'Unknown'], ['Image base', o.image_base],
    ['SHA-256', b.sha256], ['SHA-1', b.sha1], ['MD5', b.md5],
    ['Functions', `${o.functions_found.toLocaleString()} found, ${o.decompiled.toLocaleString()} decompiled`
      + (o.failed ? `, ${o.failed.toLocaleString()} failed` : '') + (o.not_reached ? `, ${o.not_reached.toLocaleString()} not reached in time` : '')],
    ['Analyzed', `${when(b.finished_at)}, Ghidra ${o.ghidra}`],
    ['Sections', list(o.sections.map((s) => `${s.address}  ${s.permissions}  ${s.name}  ${s.size.toLocaleString()} bytes`), o.sections.length)],
    ['Imports', list(o.imports.map((i) => (i.library ? `${i.library}: ${i.name}` : i.name)), o.imports_total)],
    ['Exports', list(o.exports.map((e) => `${e.address}  ${e.name}`), o.exports_total)],
  ]
  return <Box component="dl" sx={{ m: 0, p: 2, flex: 1, overflow: 'auto', display: 'grid', gridTemplateColumns: 'max-content 1fr', alignContent: 'start',
    columnGap: 3, rowGap: 0.75, '& dd': { m: 0, overflowWrap: 'anywhere', minWidth: 0 }, '& dt': { color: 'text.secondary' } }}>
    {facts.map(([k, v]) => <Box key={k} sx={{ display: 'contents' }}><dt>{k}</dt><dd>{v}</dd></Box>)}
  </Box>
}
