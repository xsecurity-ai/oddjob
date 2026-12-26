import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Chip, Dialog,
  DialogActions, DialogContent, DialogTitle, FormControlLabel, List, ListItemButton,
  ListItemText, MenuItem, Stack, Switch, Tab, Tabs, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { NameCell, WrapCell } from '../components/NameCell'
import type { ColumnDef } from '../lib/columns'
import { req, ApiError, type SkillRow, type SkillDetail, type SkillStats } from '../lib/api'
import { neon, TAB_SX } from '../theme'

const at = (slug: string) => `/api/skills/${encodeURIComponent(slug)}`
const put = (path: string, body: unknown) =>
  req<unknown>(path, { method: 'PUT', body: JSON.stringify(body) })
const why = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** The skill library: what the agent can load, and what it has loaded.
 *  A skill is instructions the agent follows, so only site admins write. */
export function SkillsView({ siteAdmin, project }: {
  siteAdmin: boolean; project: string | null
}) {
  const [tab, setTab] = useState<'library' | 'calls'>('library')
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [upload, setUpload] = useState<File | null>(null)
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['skills'],
    queryFn: () => req<{ items: SkillRow[] }>('/api/skills') })
  const stats = useQuery({ queryKey: ['skill-stats'], enabled: siteAdmin,
    queryFn: () => req<SkillStats>('/api/skills/stats') })
  const refresh = () => Promise.all(['skills', 'skill-stats', 'skill'].map(
    (key) => qc.invalidateQueries({ queryKey: [key] })))
  const words = useMemo(() => q.toLowerCase().split(/\s+/).filter(Boolean), [q])
  const names = useMemo(() => new Map(list.data?.items.map((s) => [s.slug, s.name])),
    [list.data])
  const rows = useMemo(() => {
    const counts = new Map(stats.data?.ranking.map((r) => [r.slug, r.calls]))
    return (list.data?.items ?? [])
      // Every word, anywhere: what the server and the agent's search do.
      .filter((s) => {
        const text = [s.slug, s.name, s.category, s.description, ...s.triggers,
          ...s.keywords].join(' ').toLowerCase()
        return words.every((w) => text.includes(w))
      })
      .map((s) => ({ ...s, id: s.slug, category: s.category || 'Custom', tier: s.roe_tier ?? '',
        tasks: s.ghost_tasks.join(', '), matches: s.triggers.join(', '),
        source: s.custom ? 'custom' : 'built-in',
        loads: s.for_agent && s.for_mcp ? 'agent, MCP'
          : s.for_agent ? 'agent' : s.for_mcp ? 'MCP' : 'neither',
        calls: counts.get(s.slug) ?? 0 }))
  }, [list.data, stats.data, words])
  const categories = useMemo(() => [...new Set(list.data?.items.map(
    (s) => s.category || 'Custom'))].sort(), [list.data])
  const columns = useMemo<ColumnDef[]>(() => [
    { field: 'name', headerName: 'Skill', flex: 1, minWidth: 240,
      filterValue: (s) => [s.name, s.slug],
      renderCell: ({ row: s }) => (
        <NameCell name={s.name} id={s.slug} onOpen={() => setOpen(s.slug)} />
      ) },
    { field: 'category', headerName: 'Category', width: 170, type: 'singleSelect',
      valueOptions: categories, renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'description', headerName: 'Description', flex: 3, minWidth: 340,
      renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'tier', headerName: 'Tier', width: 120 },
    { field: 'tasks', headerName: 'Ghost tasks', width: 170 },
    { field: 'matches', headerName: 'Triggers', width: 200 },
    { field: 'source', headerName: 'Source', width: 100 },
    { field: 'loads', headerName: 'Loadable by', width: 120 },
    ...(siteAdmin ? [{ field: 'calls', headerName: 'Calls', width: 90,
                       type: 'number' as const }] : []),
  ], [siteAdmin, categories])

  return (
    <Stack sx={{ flex: 1, minHeight: 0 }}>
      <Stack direction="row" spacing={1} useFlexGap
        sx={{ p: 1.5, flexWrap: 'wrap', alignItems: 'center' }}>
        <TextField size="small" placeholder="Search skills" value={q}
          onChange={(e) => setQ(e.target.value)} sx={{ minWidth: 240 }} />
        {stats.data && ([['Skills', stats.data.skills], ['Total calls', stats.data.calls],
          ['Never used', stats.data.unused.length], ['Missed calls',
            stats.data.missed.reduce((n, m) => n + m.calls, 0)]] as const).map(([label, n]) => (
          <Chip key={label} label={`${label}: ${n}`} variant="outlined" />
        ))}
        <Box sx={{ flex: 1 }} />
        {siteAdmin && <>
          <Button size="small" component="label" variant="outlined">
            Upload archive
            <input hidden type="file" accept=".zip" onChange={(e) => {
              setUpload(e.target.files?.[0] ?? null); e.target.value = ''
            }} />
          </Button>
          <Button size="small" variant="contained" onClick={() => setCreating(true)}>
            Create skill
          </Button>
        </>}
      </Stack>
      {siteAdmin && (
        <Tabs value={tab} onChange={(_, v) => setTab(v as 'library' | 'calls')} sx={TAB_SX}>
          <Tab value="library" label="Library" />
          <Tab value="calls" label="Call stats" />
        </Tabs>
      )}
      {tab === 'library' || !siteAdmin ? (
        <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex',
                   flexDirection: 'column' }}>
          <DataTable rows={rows} columns={columns} tableId="skills" siteWideExport
            loading={list.isLoading} error={list.error}
            initialSort={{ field: 'name', sort: 'asc' }}
            onRowClick={(s: SkillRow) => setOpen(s.slug)} activeRowId={open} />
        </Box>
      ) : (
        <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', p: 1.5 }}>
          {list.error && <Alert severity="error">{why(list.error)}</Alert>}
          {stats.data && <Calls data={stats.data} names={names} onOpen={setOpen} />}
        </Box>
      )}
      {open && <SkillDialog slug={open} row={list.data?.items.find((s) => s.slug === open)}
        siteAdmin={siteAdmin} project={project} onClose={() => setOpen(null)}
        onChanged={refresh} />}
      {creating && <CreateDialog onClose={() => setCreating(false)}
        onDone={(slug) => { setCreating(false); void refresh(); setOpen(slug) }} />}
      {upload && <UploadDialog file={upload} onClose={() => setUpload(null)}
        onDone={(slug) => { setUpload(null); void refresh(); setOpen(slug) }} />}
    </Stack>
  )
}

function Calls({ data, names, onOpen }: {
  data: SkillStats; names: Map<string, string>; onOpen: (slug: string) => void
}) {
  const label = (slug: string) => names.get(slug) ?? slug
  const section = (title: string, rows: { key: string; main: string; sub?: string;
    slug?: string }[], empty: string) => (
    <Box>
      <Typography sx={{ color: neon.cyan, fontSize: 13 }}>{title}</Typography>
      {!rows.length && <Typography variant="body2" color="text.secondary">{empty}</Typography>}
      <List dense>
        {rows.map((r) => (
          <ListItemButton key={r.key} disabled={!r.slug}
            onClick={() => r.slug && onOpen(r.slug)}>
            <ListItemText primary={r.main} secondary={r.sub} />
          </ListItemButton>
        ))}
      </List>
    </Box>
  )
  return (
    <Box sx={{ display: 'grid', gap: 2,
               gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' }}>
      {section('Call ranking', data.ranking.map((r) => ({ key: r.slug, slug: r.slug,
        main: `${label(r.slug)}: ${r.calls}`, sub: `last ${new Date(r.last).toLocaleString()}` })),
        'No calls recorded yet.')}
      {section('Recent calls', data.recent.map((r, i) => ({ key: `${i}`,
        slug: r.found ? r.slug : undefined, main: label(r.slug),
        sub: [new Date(r.at).toLocaleString(), r.via, r.project, r.found ? '' : 'missing']
          .filter(Boolean).join(' · ') })), 'No records yet.')}
      {section('Missing skills asked for', data.missed.map((m) => ({ key: m.slug,
        main: `${m.slug}: ${m.calls}` })), 'None.')}
      {section('Never used', data.unused.map((s) => ({ key: s, slug: s, main: label(s) })),
        'All skills have been called.')}
    </Box>
  )
}

function SkillDialog({ slug, row, siteAdmin, project, onClose, onChanged }: {
  slug: string; row?: SkillRow; siteAdmin: boolean; project: string | null
  onClose: () => void; onChanged: () => Promise<unknown>
}) {
  const skill = useQuery({ queryKey: ['skill', slug],
    queryFn: () => req<SkillDetail>(at(slug)) })
  const [file, setFile] = useState('SKILL.md')
  const [draft, setDraft] = useState<string | null>(null)
  const [newFile, setNewFile] = useState('')
  const [run, setRun] = useState({ host: '', all: false, confirm: false })
  const text = useQuery({ queryKey: ['skill', slug, file],
    queryFn: () => req<{ content: string }>(`${at(slug)}?file=${encodeURIComponent(file)}`) })
  const editable = siteAdmin && !!skill.data?.custom
  const save = useMutation({
    mutationFn: (changes: Record<string, string | null>) =>
      req<unknown>(`${at(slug)}/files`, { method: 'PATCH', body: JSON.stringify({ changes }) }),
    // The draft stays until the saved content is here, and the editor with it.
    onSuccess: async () => { await onChanged(); setDraft(null); setNewFile('') } })
  const see = useMutation({
    mutationFn: (v: { for_agent: boolean; for_mcp: boolean }) =>
      put(`${at(slug)}/visibility`, v),
    // Returned, so the switches stay disabled until they show the saved state.
    onSuccess: () => onChanged() })
  const remove = useMutation({
    mutationFn: () => req<void>(at(slug), { method: 'DELETE' }),
    onSuccess: () => { void onChanged(); onClose() } })
  const go = useMutation({
    mutationFn: () => req<{ queued: number; needs_confirm?: boolean; note: string;
      errors?: { error: string }[]; warnings?: string[] }>(`${at(slug)}/run?via=ui&project=${encodeURIComponent(project!)}`,
      { method: 'POST', body: JSON.stringify({
        host: run.host.trim(), ghosts: run.all ? 'all' : '', confirm: run.confirm }) }) })
  const s = skill.data
  const failed = save.error ?? see.error ?? remove.error ?? go.error ?? skill.error ?? text.error

  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="lg">
      <DialogTitle>
        {s?.name ?? slug}
        <Typography variant="caption" component="div" sx={{ color: neon.muted }}>
          {s?.category || 'Custom'} · <Box component="span"
            sx={{ fontFamily: `'Share Tech Mono', monospace` }}>{slug}</Box>
        </Typography>
      </DialogTitle>
      <DialogContent dividers>
        {failed && <Alert severity="error" sx={{ mb: 1 }}>{why(failed)}</Alert>}
        <Typography variant="body2" sx={{ mb: 1 }}>{s?.description}</Typography>
        {siteAdmin && row && !(slug.startsWith('oddjob-') && !row.custom) && (
          <Stack direction="row" spacing={2} sx={{ mb: 1 }}>
            {(['for_agent', 'for_mcp'] as const).map((k) => (
              <FormControlLabel key={k} label={k === 'for_agent' ? 'Agent may load' : 'MCP may load'}
                control={<Switch checked={row[k]} disabled={see.isPending} onChange={(e) => see.mutate({
                  for_agent: row.for_agent, for_mcp: row.for_mcp, [k]: e.target.checked })} />} />
            ))}
          </Stack>
        )}
        {!!s?.ghost_tasks.length && project && s.roe_tier !== 'operator-go' && (
          <Stack direction="row" spacing={1} useFlexGap
            sx={{ mb: 1.5, flexWrap: 'wrap', alignItems: 'center' }}>
            <TextField size="small" label="Host" value={run.host}
              onChange={(e) => setRun({ ...run, host: e.target.value })} />
            <FormControlLabel label="Every online ghost" control={<Checkbox checked={run.all}
              onChange={(e) => setRun({ ...run, all: e.target.checked })} />} />
            {s.roe_tier === 'active' && <FormControlLabel label="Confirm active testing"
              control={<Checkbox checked={run.confirm}
                onChange={(e) => setRun({ ...run, confirm: e.target.checked })} />} />}
            <Button variant="contained" size="small"
              disabled={!run.host.trim() || go.isPending
                || (s.roe_tier === 'active' && !run.confirm)}
              onClick={() => go.mutate()}>
              Run {s.ghost_tasks.join(', ')} first in queue
            </Button>
          </Stack>
        )}
        {go.data && <Alert severity={go.data.queued ? 'success' : 'warning'} sx={{ mb: 1 }}>
          Queued {go.data.queued}. {[...(go.data.warnings ?? []),
            ...(go.data.errors ?? []).map((e) => e.error)].join('; ') || go.data.note}
        </Alert>}
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
          <Box sx={{ width: { sm: 220 }, flexShrink: 0 }}>
            <List dense>
              {s?.files.map((f) => (
                <ListItemButton key={f} selected={f === file}
                  onClick={() => { setFile(f); setDraft(null) }}>
                  <ListItemText primary={f} slotProps={{ primary: { noWrap: true } }} />
                </ListItemButton>
              ))}
            </List>
            {editable && (
              <Stack direction="row" spacing={0.5}>
                <TextField size="small" placeholder="folder/file.md" value={newFile}
                  onChange={(e) => setNewFile(e.target.value)} />
                <Button size="small" // Saving reloads the editor, so an unsaved edit goes first.
                  disabled={!newFile.trim() || draft !== null
                    || s!.files.includes(newFile.trim())}
                  onClick={() => save.mutate({ [newFile.trim()]: '' })}>Add</Button>
              </Stack>
            )}
          </Box>
          <TextField multiline fullWidth minRows={16} maxRows={28}
            value={draft ?? text.data?.content ?? ''}
            onChange={(e) => setDraft(e.target.value)}
            // Not editable until the file is here: typing into the empty
            // stand-in would save over it.
            slotProps={{ input: { readOnly: !editable || !text.data || save.isPending,
              sx: { fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5 } } }} />
        </Stack>
      </DialogContent>
      <DialogActions>
        {editable && <>
          <Button color="error" disabled={remove.isPending} onClick={() => {
            if (window.confirm(`Delete the skill ${slug}? This cannot be undone.`)) remove.mutate()
          }}>Delete skill</Button>
          {file !== 'SKILL.md' && <Button color="error" onClick={() => {
            if (window.confirm(`Delete ${file}?`)) {
              // Moved only once it is gone: a failed delete keeps the draft
              // with the file it belongs to.
              save.mutate({ [file]: null }, { onSuccess: () => setFile('SKILL.md') })
            }
          }}>Delete file</Button>}
          <Box sx={{ flex: 1 }} />
          <Button variant="contained" disabled={draft === null || save.isPending}
            onClick={() => save.mutate({ [file]: draft ?? '' })}>Save</Button>
        </>}
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  )
}

const SLUG = /^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$/
const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)

function CreateDialog({ onClose, onDone }: {
  onClose: () => void; onDone: (slug: string) => void
}) {
  const [v, set] = useState({ slug: '', name: '', category: '', description: '', tier: '', tasks: '',
                              triggers: '', body: '' })
  const create = useMutation({
    mutationFn: () => {
      // JSON strings and arrays are valid YAML, so nothing typed can break the header.
      const head = [`name: ${JSON.stringify(v.name)}`,
        `description: ${JSON.stringify(v.description)}`,
        v.category.trim() && `category: ${JSON.stringify(v.category.trim())}`,
        v.tier && `roe_tier: ${v.tier}`,
        `ghost_tasks: ${JSON.stringify(lines(v.tasks))}`,
        `triggers: ${JSON.stringify(lines(v.triggers))}`].filter(Boolean).join('\n')
      const body = v.body.trim() || `# ${v.name}\n\n## Identify\n\n## Verify\n\n## Report`
      return put(`${at(v.slug)}?create=true`, { files: { 'SKILL.md': `---\n${head}\n---\n\n${body}\n` } })
    },
    onSuccess: () => onDone(v.slug) })
  const field = (k: keyof typeof v, label: string, help?: string, rows = 1) => (
    <TextField size="small" label={label} helperText={help} value={v[k]} multiline={rows > 1}
      minRows={rows} onChange={(e) => set({ ...v, [k]: e.target.value })} />
  )
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>Create skill</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={1.5}>
          {create.error && <Alert severity="error">{why(create.error)}</Alert>}
          {field('name', 'Name', 'Plain words, e.g. Exposed admin panels')}
          {field('slug', 'ID', 'Lowercase letters, digits and hyphens, 1–64 characters. It cannot change later')}
          {field('category', 'Category', 'Optional, e.g. Web')}
          {field('description', 'Description', 'What this skill does and when to use it', 2)}
          <TextField select size="small" label="Tier" value={v.tier}
            onChange={(e) => set({ ...v, tier: e.target.value })}>
            <MenuItem value="">Operator runs it (no tier)</MenuItem>
            <MenuItem value="recon">recon — agent may queue</MenuItem>
            <MenuItem value="active">active — needs a confirm</MenuItem>
            <MenuItem value="operator-go">operator-go — never queued</MenuItem>
          </TextField>
          {field('tasks', 'Ghost tasks', 'Comma separated, e.g. httpx, nuclei')}
          {field('triggers', 'Triggers', 'e.g. service:https, port:8443')}
          {field('body', 'Body', 'A skeleton is written when empty', 8)}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" onClick={() => create.mutate()}
          disabled={!SLUG.test(v.slug) || !v.name.trim() || !v.description.trim() || create.isPending}>
          Create
        </Button>
      </DialogActions>
    </Dialog>
  )
}

function UploadDialog({ file, onClose, onDone }: {
  file: File; onClose: () => void; onDone: (slug: string) => void
}) {
  const [slug, setSlug] = useState(file.name.replace(/\.zip$/i, '').toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64))
  const [overwrite, setOverwrite] = useState(false)
  const send = useMutation({
    mutationFn: async () => {
      const form = new FormData()
      form.append('file', file, file.name)
      // Multipart, so not via `req`: its JSON content type would break the boundary.
      const res = await fetch(`/api/skills/upload?slug=${encodeURIComponent(slug)}`
        + `&overwrite=${overwrite}`, { method: 'POST', body: form,
        credentials: 'same-origin', headers: { Accept: 'application/json' } })
      if (!res.ok) {
        const b = await res.json().catch(() => null)
        throw new ApiError(res.status, String(b?.detail ?? res.statusText))
      }
    },
    onSuccess: () => onDone(slug) })
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="xs">
      <DialogTitle>Upload a .zip containing SKILL.md</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={1.5}>
          {send.error && <Alert severity="error">{why(send.error)}</Alert>}
          <TextField size="small" label="ID" value={slug}
            onChange={(e) => setSlug(e.target.value)} />
          <FormControlLabel label="Overwrite a custom skill with the same ID"
            control={<Checkbox checked={overwrite}
              onChange={(e) => setOverwrite(e.target.checked)} />} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" disabled={!SLUG.test(slug) || send.isPending}
          onClick={() => send.mutate()}>Upload</Button>
      </DialogActions>
    </Dialog>
  )
}
