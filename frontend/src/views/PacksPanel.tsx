import { useCallback, useRef, useState } from 'react'
import {
  Box, Button, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle, ListItemButton,
  Menu, MenuItem, Stack, TextField, Typography, alpha,
} from '@mui/material'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, req, type PackDetail, type PackDoc, type ReportPack } from '../lib/api'
import { useAuth } from '../lib/auth'
import { MarkdownView } from '../components/reportMarkdown'
import { neon } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { CloneDialog, ImportDialog, LoadError, Loading } from './reportsWidgets'

function typeStyles() {
  const muted = { fontSize: TYPE.body, color: neon.muted }
  const quiet = { ...muted, textTransform: 'none', fontSize: TYPE.ui }
  const primary = { ...quiet, color: neon.green, borderColor: alpha(neon.green, 0.5) }
  const heading = { fontSize: TYPE.title, fontWeight: 700, color: neon.text, overflowWrap: 'anywhere' }
  const line = `1px solid ${alpha(neon.muted, 0.24)}`
  return { muted, quiet, primary, heading, line }
}
const pinMessage = 'Existing reports keep their pinned revision until explicitly upgraded.'

export function PacksPanel({ project }: { project: string }) {
  return <TypeLibrary key={project} project={project} />
}

function TypeLibrary({ project }: { project: string }) {
  const { muted, quiet, heading, line } = typeStyles()
  const { canWrite, me } = useAuth()
  const canAdd = canWrite(project)
  const qc = useQueryClient()
  const [selected, setSelected] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [cloning, setCloning] = useState(false)
  const [newName, setNewName] = useState('')
  const [creating, setCreating] = useState(false)
  const [importText, setImportText] = useState<string | null>(null)
  const [fileError, setFileError] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)
  const [returnTo, setReturnTo] = useState<number | null>(null)
  const [deletedName, setDeletedName] = useState<string | null>(null)
  const focusAfterDeletion = useCallback((node: HTMLElement | null) => {
    if (deletedName !== null) node?.focus()
  }, [deletedName])
  const packs = useQuery({ queryKey: ['report-packs', project], queryFn: () => api.reportPacks(project) })
  const detail = useQuery({
    queryKey: ['report-pack', selected], queryFn: () => api.reportPack(selected!), enabled: selected !== null,
  })
  const refresh = (id: number) => {
    void qc.invalidateQueries({ queryKey: ['report-packs', project] })
    for (const key of ['report-pack', 'pack-history']) {
      void qc.invalidateQueries({ queryKey: [key, id] })
    }
  }
  const added = (id: number) => {
    setImportText(null); setCloning(false); setCreating(false); setNewName(''); setSearch(''); setDeletedName(null); setSelected(id); refresh(id)
  }
  const create = useMutation({ mutationFn: () => api.createPack(project, newName.trim()), onSuccess: p => added(p.id) })
  const close = () => { setReturnTo(selected); setSelected(null) }
  const deleted = (pack: PackDetail) => {
    setSelected(null); setReturnTo(null); setDeletedName(pack.name)
    const lists = { queryKey: ['report-packs'] }
    void qc.cancelQueries(lists)
    qc.setQueriesData<ReportPack[]>(lists, rows => rows?.filter(row => row.id !== pack.id))
    void qc.invalidateQueries(lists)
    for (const key of ['report-pack', 'pack-history', 'pack-usage']) {
      qc.removeQueries({ queryKey: [key, pack.id] })
    }
  }
  const rows = packs.data ?? []
  const query = search.trim().toLowerCase()
  const matches = rows.filter(p => [p.name, p.builtin ? 'Built-in' : p.project_code ?? 'Shared']
    .join(' ').toLowerCase().includes(query))
  const pack = detail.data

  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 2, pb: 4 }}>
      <Box sx={{ maxWidth: 820, mx: 'auto', pt: 2 }}>
        {selected === null ? <>
          <Stack direction="row" sx={{ alignItems: 'center', gap: 1, mb: 1.5 }}>
            <Typography component="h2" tabIndex={deletedName === null ? undefined : -1}
              ref={focusAfterDeletion}
              sx={{ ...heading, flex: 1 }}>Choose a report type</Typography>
            {canAdd && <>
              <Button size="small" variant="outlined" onClick={() => setCreating(true)}>New type</Button>
              <input ref={fileInput} type="file" accept=".json,application/json" hidden
                onChange={async e => {
                  const file = e.target.files?.[0]
                  e.target.value = ''
                  if (!file) return
                  setFileError(false)
                  try { setImportText(await file.text()) } catch { setFileError(true) }
                }} />
              <Button size="small" sx={quiet} onClick={() => fileInput.current?.click()}>Import JSON</Button>
            </>}
          </Stack>
          {creating && <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
            <TextField size="small" autoFocus label="Type name" value={newName} onChange={e => setNewName(e.target.value)} />
            <Button disabled={!newName.trim() || create.isPending} onClick={() => create.mutate()}>Create type</Button>
            <Button onClick={() => setCreating(false)}>Cancel</Button>
          </Stack>}
          {create.isError && <LoadError e={create.error} />}
          {deletedName !== null && <Typography sx={muted} role="status">Deleted {deletedName}.</Typography>}
          {fileError && <Typography role="alert">Could not read the file.</Typography>}
          {(rows.length > 8 || search) && <TextField size="small" fullWidth label="Find a report type"
            type="search" value={search} onChange={e => { setReturnTo(null); setSearch(e.target.value) }} sx={{ mb: 1.5 }} />}
          {packs.isLoading && <Loading />}
          {packs.isError && <LoadError e={packs.error} />}
          {packs.isSuccess && !matches.length && <Typography sx={muted} role="status">
            {rows.length ? 'No matching report types.' : 'No report types yet.'}
          </Typography>}
          {matches.map(p => (
            <ListItemButton key={p.id} component="button" type="button" autoFocus={returnTo === p.id}
              onClick={() => { setDeletedName(null); setSelected(p.id) }} sx={{ width: '100%', gap: 1, py: 1.8, px: 1,
                borderBottom: line, '&:first-of-type': { borderTop: line }, '&.Mui-focusVisible': { outline: '2px solid currentColor' } }}>
              <Box component="span" sx={{ flex: 1, minWidth: 0 }}>
                <Typography component="span" sx={{ ...heading, display: 'block' }}>{p.name}</Typography>
                <Typography component="span" sx={muted}>
                  {p.builtin ? 'Built-in' : p.project_code ?? 'Shared'} · {p.latest_revision ? `Revision ${p.latest_revision}` : 'No revision'}
                </Typography>
              </Box>
              <ChevronRightIcon sx={{ fontSize: ICON.heading, color: neon.muted }} />
            </ListItemButton>
          ))}
        </> : <Box key={selected}>
          {!pack && <Button autoFocus size="small" startIcon={<ArrowBackIcon />} sx={quiet}
            onClick={close}>All report types</Button>}
          {detail.isLoading && <Loading />}
          {detail.isError && <LoadError e={detail.error} />}
          {pack && <PackReader pack={pack}
            canManage={!pack.builtin && (pack.project_code ? canWrite(pack.project_code) : !!me?.user.is_site_admin)}
            onCopy={canAdd ? () => setCloning(true) : undefined} onClose={close}
            onChanged={() => refresh(pack.id)} onDeleted={() => deleted(pack)} />}
        </Box>}
        {cloning && selected !== null && <CloneDialog source={selected} project={project}
          onClose={() => setCloning(false)} onCloned={added} />}
        {importText !== null && <ImportDialog project={project} initial={importText}
          onClose={() => setImportText(null)} onImported={added} />}
      </Box>
    </Box>
  )
}

type Section = 'Documents' | 'History'

function firstPath(docs: PackDoc[]) {
  return docs.find(d => d.path.toLowerCase() === 'template.md')?.path ?? docs[0]?.path ?? ''
}

// The ZIP contains separate files. JSON import needs the document text inline.
function exportJson(pack: PackDetail) {
  const data = { name: pack.name, slug: pack.slug, revision: pack.latest_revision,
    manifest: pack.manifest, documents: pack.documents, sha256: (pack.lint as { sha256?: string }).sha256 }
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  a.download = `${pack.slug}-r${pack.latest_revision}.json`
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

function PackReader({ pack, canManage, onCopy, onChanged, onClose, onDeleted }: {
  pack: PackDetail; canManage: boolean; onCopy?: () => void; onChanged: () => void; onClose: () => void
  onDeleted: () => void
}) {
  const { muted, quiet, primary, heading, line } = typeStyles()
  const qc = useQueryClient()
  // Freeze the base while editing: a background refresh must never reset a draft.
  const [base, setBase] = useState<PackDetail | null>(null)
  const [draftDocs, setDocs] = useState(pack.documents)
  const editing = base !== null
  const docs = editing ? draftDocs : pack.documents
  const [path, setPath] = useState(firstPath(docs))
  const openDoc = docs.some(d => d.path === path) ? path : firstPath(docs)
  const doc = docs.find(d => d.path === openDoc)
  const [section, setSection] = useState<Section>('Documents')
  const [menu, setMenu] = useState<HTMLElement | null>(null)
  const [review, setReview] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [note, setNote] = useState('')
  const [addPath, setAddPath] = useState('')
  const stale = editing && base.latest_revision_id !== pack.latest_revision_id
  const changes: { label: string; before?: string; after?: string }[] = []
  if (base) {
    const old = new Map(base.documents.map(d => [d.path, d.text]))
    for (const d of docs) {
      const before = old.get(d.path)
      if (before !== d.text) changes.push({
        label: `${before === undefined ? 'Added' : 'Edited'} ${d.path}`, before, after: d.text,
      })
      old.delete(d.path)
    }
    for (const [removed, before] of old) changes.push({ label: `Removed ${removed}`, before })
  }
  const history = useQuery({ queryKey: ['pack-history', pack.id], queryFn: () => api.packHistory(pack.id), enabled: section === 'History' })
  const archive = useMutation({ mutationFn: () => api.archivePack(pack.id), onSuccess: () => { onChanged(); onClose() } })
  const remove = useMutation({
    mutationFn: () => req<void>(`/api/reports/packs/${pack.id}`, { method: 'DELETE' }),
    onSuccess: onDeleted,
  })
  const save = useMutation({
    mutationFn: () => api.appendPackRevision(pack.id, {
      name: pack.name, manifest: (base ?? pack).manifest, documents: docs, note: note.trim() || undefined,
      expected_revision: (base ?? pack).latest_revision!,
    }),
    onSuccess: saved => {
      qc.setQueryData(['report-pack', pack.id], saved)
      setBase(null); setReview(false); setSection('Documents')
      onChanged()
    },
  })
  function edit() {
    setBase(pack); setDocs(pack.documents); setSection('Documents')
    setNote(''); setAddPath(''); save.reset()
  }
  return (
    <Stack spacing={1.5}>
      <Button autoFocus size="small" startIcon={<ArrowBackIcon />} sx={{ ...quiet, alignSelf: 'flex-start' }}
        onClick={() => {
          if (!editing) onClose()
          else if ((!changes.length && !note) || window.confirm('Discard your draft changes?')) setBase(null)
        }}>{editing ? 'Cancel editing' : 'All report types'}</Button>
      <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
        <Box sx={{ flex: '1 1 240px' }}>
          <Typography component="h2" sx={heading}>{pack.name}</Typography>
          <Typography sx={muted}>
            {editing ? 'Editing draft' : pack.builtin ? 'Built-in · Read-only' : canManage ? pack.project_code ?? 'Shared' : 'Read-only'}
            {' · '}Revision {base?.latest_revision ?? pack.latest_revision}
          </Typography>
        </Box>
        {!editing && <>
          <Button sx={quiet} aria-haspopup="menu" aria-expanded={!!menu} endIcon={<ExpandMoreIcon />}
            onClick={e => setMenu(e.currentTarget)}>More</Button>
          <Menu anchorEl={menu} open={!!menu} onClose={() => setMenu(null)} onClick={() => setMenu(null)}>
            <MenuItem onClick={() => setSection('History')}>History</MenuItem>
            {canManage && onCopy && <MenuItem onClick={onCopy}>Copy report type</MenuItem>}
            <MenuItem onClick={() => exportJson(pack)}>Export JSON</MenuItem>
            <MenuItem component="a" href={`${api.packExportUrl(pack.id)}?revision=${pack.latest_revision}`} download>Export ZIP</MenuItem>
            {canManage && <MenuItem disabled={archive.isPending} onClick={() => {
              if (window.confirm(`Archive ${pack.name}?`)) archive.mutate()
            }}>Archive</MenuItem>}
            {canManage && <MenuItem sx={{ color: 'error.main' }} disabled={archive.isPending}
              onClick={() => { remove.reset(); setConfirmDelete(true) }}>Delete report type…</MenuItem>}
          </Menu>
          {canManage ? <Button variant="outlined" sx={primary} onClick={edit}>Edit report type</Button>
            : onCopy && <Button variant="outlined" sx={primary} onClick={onCopy}>Make a copy</Button>}
        </>}
        {editing && <Button variant="outlined" sx={primary} disabled={!changes.length || stale}
          onClick={() => setReview(true)}>Review changes</Button>}
      </Stack>
      {archive.isError && <LoadError e={archive.error} />}
      {stale && <Typography role="alert">A newer revision is available. Copy your edits before reopening this type.</Typography>}
      <Stack direction="row" sx={{ borderTop: line, pt: 1.5, alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
        {section !== 'Documents' ? <>
          <Button sx={quiet} onClick={() => setSection('Documents')}>Back to documents</Button>
          <Typography component="h3" sx={heading}>{section}</Typography>
        </> : <>
          <Typography sx={muted}>Files · {docs.length}</Typography>
          {editing && <>
            {doc && <Button sx={quiet} onClick={() => {
              if (window.confirm(`Remove ${openDoc} from the draft?`)) setDocs(docs.filter(d => d !== doc))
            }}>Remove</Button>}
            <Box component="form" sx={{ display: 'flex', gap: 0.5 }} onSubmit={e => {
              e.preventDefault()
              const p = addPath.trim()
              if (!p || docs.some(d => d.path === p)) return
              setDocs([...docs, { path: p, text: '' }]); setPath(p); setAddPath('')
            }}>
              <TextField size="small" label="New path" placeholder="voice.md" value={addPath}
                sx={{ width: 140 }} onChange={e => setAddPath(e.target.value)} />
              <Button type="submit" sx={quiet} disabled={!addPath.trim() || docs.some(d => d.path === addPath.trim())}>Add</Button>
            </Box>
          </>}
        </>}
      </Stack>
      {section === 'Documents' && <Box sx={{ display: 'grid', gridTemplateColumns: 'minmax(160px, 30%) 1fr', gap: 2 }}>
        <Box component="nav" aria-label="Report type files" sx={{ borderRight: line, pr: 1 }}>
          <FileTree docs={docs} selected={openDoc} onPick={setPath} />
        </Box>
        <Box sx={{ minWidth: 0 }}>{!doc ? <Typography sx={muted}>No documents.</Typography>
        : editing ? <TextField key={doc.path} multiline minRows={14} fullWidth value={doc.text}
          onChange={e => setDocs(docs.map(d => d === doc ? { ...d, text: e.target.value } : d))}
          slotProps={{ htmlInput: { 'aria-label': `Edit ${doc.path}` }, input: { sx: { fontSize: TYPE.body, lineHeight: 1.65 } } }} />
        : <Box component="article" sx={{ pt: 1, overflowWrap: 'anywhere' }}>
          {!doc.text ? <Typography sx={muted}>Empty document.</Typography> : /\.m(?:d|down|arkdown)$/i.test(doc.path)
            ? <MarkdownView markdown={doc.text} /> : <Box component="pre" sx={{ whiteSpace: 'pre-wrap' }}>{doc.text}</Box>}
        </Box>}</Box></Box>}
      {section === 'History' && <Box>
        <Typography sx={{ ...muted, mb: 1 }}>Last modified {new Date(pack.updated_at).toLocaleString()}</Typography>
        {history.isLoading && <Loading />}
        {history.isError && <LoadError e={history.error} />}
        <Stack spacing={0.6}>
          {(history.data ?? []).map((h) => (
            <Box key={h.id}>
              <Typography sx={{ fontSize: TYPE.body, color: neon.text }}>
                revision {h.revision}
                {pack.latest_revision === h.revision ? ' · current' : ''}
              </Typography>
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                {h.author ?? 'someone'} · {new Date(h.created_at).toLocaleString()}
              </Typography>
              {h.note && (
                <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                  {h.note}
                </Typography>
              )}
            </Box>
          ))}
        </Stack>
      </Box>}
      <Dialog open={review} onClose={() => !save.isPending && setReview(false)} fullWidth maxWidth="sm"
        aria-labelledby="revision-review">
        <DialogTitle id="revision-review">Review changes to {pack.name}</DialogTitle>
        <DialogContent>
          <Typography>{pinMessage}</Typography>
          <Box sx={{ overflowWrap: 'anywhere', my: 2, '& summary': { cursor: 'pointer', py: 0.5 },
            '& pre': { whiteSpace: 'pre-wrap', fontSize: TYPE.body } }}>
            {changes.map(({ label, before, after }) => <details key={label}>
              <summary>{label}</summary>
              {before !== undefined && <><Typography sx={muted}>Current</Typography><pre>{before}</pre></>}
              {after !== undefined && <><Typography sx={muted}>Draft</Typography><pre>{after}</pre></>}
            </details>)}
          </Box>
          <TextField fullWidth label="Change note (optional)" value={note} disabled={save.isPending}
            onChange={e => setNote(e.target.value)} sx={{ mt: 1 }} />
          {stale && <Typography role="alert">A newer revision is available.</Typography>}
          {save.isError && <LoadError e={save.error} />}
        </DialogContent>
        <DialogActions>
          <Button sx={quiet} disabled={save.isPending} onClick={() => setReview(false)}>Continue editing</Button>
          <Button variant="outlined" sx={primary} disabled={save.isPending || stale || !canManage || !changes.length}
            onClick={() => save.mutate()}>
            {save.isPending ? 'Saving…' : `Save as revision ${(pack.latest_revision ?? 0) + 1}`}
          </Button>
        </DialogActions>
      </Dialog>
      <Dialog open={confirmDelete} onClose={() => !remove.isPending && setConfirmDelete(false)}
        fullWidth maxWidth="xs" aria-labelledby="delete-report-type" aria-describedby="delete-report-type-copy">
        <DialogTitle id="delete-report-type">Delete {pack.name}?</DialogTitle>
        <DialogContent>
          <DialogContentText id="delete-report-type-copy">
            This permanently deletes the report type and all its revisions. Report types used by any
            current or historical report revision, including archived reports, cannot be deleted.
          </DialogContentText>
          {remove.isError && <LoadError e={remove.error} />}
        </DialogContent>
        <DialogActions>
          <Button autoFocus disabled={remove.isPending} onClick={() => setConfirmDelete(false)}>Cancel</Button>
          <Button color="error" variant="contained" disabled={remove.isPending || !canManage}
            onClick={() => remove.mutate()}>{remove.isPending ? 'Deleting…' : 'Delete permanently'}</Button>
        </DialogActions>
      </Dialog>
    </Stack>
  )
}

function FileTree({ docs, selected, onPick, prefix = '' }: {
  docs: PackDoc[]; selected: string; onPick: (path: string) => void; prefix?: string
}) {
  const children = [...new Set(docs.filter(d => d.path.startsWith(prefix))
    .map(d => d.path.slice(prefix.length).split('/')[0]))].sort()
  return <Stack spacing={0.2}>{children.map(name => {
    const path = prefix + name
    const folder = docs.some(d => d.path.startsWith(`${path}/`))
    return <Box key={path}>
      {folder && <Box component="details" open sx={{ '& > summary': { cursor: 'pointer', py: 0.4 }, pl: 0.7 }}>
        <summary>{name}/</summary><FileTree docs={docs} prefix={`${path}/`} selected={selected} onPick={onPick} />
      </Box>}
      {docs.some(d => d.path === path) && <ListItemButton selected={selected === path} onClick={() => onPick(path)}
        sx={{ py: 0.45, px: 1, fontSize: TYPE.body, overflowWrap: 'anywhere' }}>{name}</ListItemButton>}
    </Box>
  })}</Stack>
}
