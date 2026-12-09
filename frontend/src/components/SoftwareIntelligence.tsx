import { useState, type ReactNode } from 'react'
import {
  Alert, Box, Button, CircularProgress, Dialog, DialogActions, DialogContent,
  DialogTitle, IconButton, Link, MenuItem, Stack, Tab, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, Tabs, TextField, Typography,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '../lib/auth'
import { parse, replace, useRouteParam, useTab } from '../lib/route'
import {
  currentAssessment, downloadText, softwareApi,
  type RelatedLink, type ResearchArtifact, type SoftwareDeploymentRow, type SoftwareRecord,
  type VersionKnowledge,
} from '../lib/software'

const TABS = ['links', 'templates', 'files'] as const
const LABELS = { links: 'Related links', templates: 'Nuclei templates', files: 'Intel' }
const README_GUIDANCE = 'README.md is the entrypoint: keep it brief and link to detailed files for progressive disclosure; it may be blank.'
const compactButton = { minWidth: 0, px: 0.75, py: 0.25, fontSize: 12, textTransform: 'none' } as const
const sentence = (text: string) => {
  const flat = text.trim().replace(/\s+/g, ' ')
  return (flat.match(/^.*?[.!?](?:\s|$)/)?.[0] ?? flat).trim()
}
const detail = (text: string) => <Box component="span" title={text} sx={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{sentence(text) || '—'}</Box>
const sourceLabel = (url: string) => {
  try { return new URL(url).hostname }
  catch { return url }
}

type Column<T> = { label: string; width?: string; cell: (row: T) => ReactNode }
function Rows<T extends {id: string}>({ label, rows, columns }: {label: string; rows: T[]; columns: Column<T>[]}) {
  return <TableContainer><Table size="small" aria-label={label} sx={{ tableLayout: 'fixed',
    '& td, & th': { py: 0.4, px: 1, fontSize: 12, lineHeight: 1.5 },
    '& td': { verticalAlign: 'middle', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
    '& th': { whiteSpace: 'nowrap' },
  }}><TableHead><TableRow>{columns.map(c => <TableCell key={c.label} sx={{ width: c.width }}>{c.label}</TableCell>)}</TableRow></TableHead>
    <TableBody>{rows.map(r => <TableRow key={r.id}>{columns.map(c => <TableCell key={c.label}>{c.cell(r) ?? '—'}</TableCell>)}</TableRow>)}
      {rows.length === 0 && <TableRow><TableCell colSpan={columns.length}>No {label.toLowerCase()} recorded.</TableCell></TableRow>}
    </TableBody>
  </Table></TableContainer>
}

// Only file links and http(s) references are interactive; text and HTML stay inert.
function ResearchText({ file, files, open }: {file: ResearchArtifact; files: ResearchArtifact[]; open: (id: string) => void}) {
  const parts: ReactNode[] = []
  let offset = 0
  for (const match of file.content.matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)) {
    parts.push(file.content.slice(offset, match.index))
    const target = files.find(f => f.filename === match[2].replace(/^\.\//, ''))
    parts.push(target ? <Link key={match.index} component="button" onClick={() => open(target.id)} sx={{ font: 'inherit', verticalAlign: 'baseline' }}>{match[1]}</Link>
      : /^https?:\/\//.test(match[2]) ? <Link key={match.index} href={match[2]} target="_blank" rel="noopener noreferrer">{match[1]}</Link> : match[0])
    offset = match.index + match[0].length
  }
  parts.push(file.content.slice(offset))
  return <Box component="pre" sx={{ m: 0, p: 1, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: 12, lineHeight: 1.5 }}>{file.content ? parts : 'This file is blank.'}</Box>
}

export function SoftwareIntelligence({ row, onClose }: {row: SoftwareDeploymentRow; onClose?: () => void}) {
  const { canWrite } = useAuth()
  const [tab] = useTab(TABS, 'links', useRouteParam('tab'))
  const section = useRouteParam('section')
  const [editing, setEditing] = useState<{kind: 'artifact' | 'template'; record: SoftwareRecord; artifact?: ResearchArtifact} | null>(null)
  const [editLink, setEditLink] = useState<SoftwareRecord | null>(null)
  const query = useQuery({ queryKey: ['software-detail', row.software_id], queryFn: () => softwareApi.get(row.software_id) })
  const record = query.data
  const deployment = record?.dossier.deployments.find(d => d.id === row.deployment_id)
  if (query.isLoading) return <CircularProgress size={20} sx={{ m: 2 }} />
  if (query.error) return <Alert severity="error">{query.error.message}</Alert>
  if (!record || !deployment) return <Alert severity="info">This software deployment is no longer available.</Alert>
  const intel = deployment.intelligence
  const primaryId = currentAssessment(intel)?.template.id
  const writable = canWrite(record.project_code)
  const open = (next: string, id?: string) => replace({ ...parse(window.location.pathname), tab: next, section: id })
  const template = tab === 'templates' ? intel.templates.find(t => t.id === section) : undefined
  const file = intel.artifacts.find(a => a.id === section) ?? intel.artifacts.find(a => a.filename === 'README.md')
  return <Box sx={{ minHeight: 0, flex: 1, display: 'flex', flexDirection: 'column' }}>
    <Stack direction="row" sx={{ px: 1, py: 0.25, alignItems: 'center', gap: 1, flexShrink: 0, borderBottom: 1, borderColor: 'divider' }}>
      <Typography sx={{ flex: 1, fontSize: 12.5 }}>{row.software} on {row.target}</Typography>
      {record.dossier.sample && <Typography variant="caption" color="text.secondary">Illustrative data</Typography>}
      {onClose && <IconButton size="small" aria-label="Close software details" onClick={onClose}><CloseIcon sx={{ fontSize: 16 }} /></IconButton>}
    </Stack>
    <Tabs value={tab} onChange={(_, value) => open(value)} variant="scrollable" scrollButtons="auto" aria-label="Software details tabs" sx={{ flexShrink: 0, minHeight: 30 }}>
      {TABS.map(t => <Tab key={t} value={t} label={LABELS[t]} id={`intel-${row.id}-${t}`} aria-controls={`intel-panel-${row.id}-${t}`} sx={{ minHeight: 30, py: 0.25, px: 1.5, fontSize: 12 }} />)}
    </Tabs>
    <Box role="tabpanel" id={`intel-panel-${row.id}-${tab}`} aria-labelledby={`intel-${row.id}-${tab}`} sx={{ flex: 1, minHeight: 0, overflow: tab === 'files' ? 'hidden' : 'auto', display: 'flex', flexDirection: 'column' }}>
      {tab === 'links' && <>
        {writable && <Box sx={{ display: 'flex', justifyContent: 'flex-end', px: 0.5 }}><Button sx={compactButton} onClick={() => setEditLink(record)}>Add link</Button></Box>}
        <Rows label="Related links" rows={intel.related_links} columns={[
          { label: 'Link', width: '32%', cell: l => <Link href={l.url} title={l.url} target="_blank" rel="noopener noreferrer">{l.title}</Link> },
          { label: 'Details', cell: l => detail(l.description) },
        ]} />
      </>}
      {tab === 'templates' && <>
        <Stack direction="row" sx={{ px: 1, alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
          <Typography variant="caption" color="text.secondary">Nuclei execution is not available.</Typography>
          {writable && <Button sx={compactButton} onClick={() => setEditing({kind: 'template', record})}>Attach template</Button>}
        </Stack>
        <Rows label="Nuclei templates" rows={intel.templates} columns={[
          { label: 'Template', width: '32%', cell: t => <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            {t.id === primaryId && <Box component="span" role="img" aria-label="Primary version template" title="Used to generate the displayed version" sx={{ fontSize: 13 }}>★</Box>}
            <Link component="button" onClick={() => open('templates', t.id)} sx={{ font: 'inherit', textAlign: 'left', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{t.name} · r{t.revision}</Link>
          </Box> },
          { label: 'Description', cell: t => detail(t.description || t.interpretations[0]?.reasoning || '') },
          { label: 'Source', width: '20%', cell: t => t.source_url ? <Link href={t.source_url} title={t.source_url} target="_blank" rel="noopener noreferrer">{sourceLabel(t.source_url)}</Link> : '—' },
        ]} />
      </>}
      {tab === 'files' && <>
        <Stack direction="row" sx={{ px: 1, alignItems: 'center', justifyContent: 'space-between', gap: 1, borderBottom: 1, borderColor: 'divider', flexShrink: 0 }}>
          <Typography variant="caption" color="text.secondary">{README_GUIDANCE}</Typography>
          {writable && <Button sx={{ ...compactButton, flexShrink: 0 }} onClick={() => setEditing({kind: 'artifact', record})}>Add file</Button>}
        </Stack>
        <Box sx={{ display: 'flex', flex: 1, minHeight: 0 }}>
          <Box component="nav" aria-label="Intel files" sx={{ width: 220, flexShrink: 0, borderRight: 1, borderColor: 'divider', overflow: 'auto', py: 0.5 }}>
            {[...intel.artifacts].sort((a, b) => a.filename === 'README.md' ? -1 : b.filename === 'README.md' ? 1 : a.filename.localeCompare(b.filename)).map(a =>
              <Box component="button" key={a.id} aria-current={file?.id === a.id ? 'page' : undefined} onClick={() => open('files', a.id)}
                sx={{ display: 'block', width: '100%', border: 0, px: 1, py: 0.35, textAlign: 'left', cursor: 'pointer', fontFamily: 'monospace', fontSize: 12, color: 'text.primary', whiteSpace: 'nowrap', bgcolor: file?.id === a.id ? 'action.selected' : 'transparent', '&:hover': { bgcolor: 'action.hover' } }}>{a.filename}</Box>)}
          </Box>
          {file && <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
            <Stack direction="row" sx={{ px: 1, alignItems: 'center', gap: 1, borderBottom: 1, borderColor: 'divider', flexShrink: 0 }}>
              <Typography sx={{ flex: 1, fontFamily: 'monospace', fontSize: 12 }}>{file.filename}</Typography>
              <Button sx={compactButton} onClick={() => downloadText(file.filename, file.content)}>Download</Button>
              {writable && <Button sx={compactButton} onClick={() => setEditing({kind: 'artifact', record, artifact: file})}>Edit</Button>}
            </Stack>
            <Box aria-label="Intel file preview" sx={{ flex: 1, minHeight: 0, overflow: 'auto' }}>
              <ResearchText file={file} files={intel.artifacts} open={id => open('files', id)} />
            </Box>
          </Box>}
        </Box>
      </>}
    </Box>
    <Dialog open={!!template} onClose={() => open('templates')} fullWidth maxWidth="md" aria-labelledby="template-preview-title">
      <DialogTitle id="template-preview-title" sx={{ py: 1, fontSize: 14 }}>{template?.name} · r{template?.revision}</DialogTitle>
      <DialogContent dividers>
        {template && <>
          <Typography sx={{ fontSize: 12, mb: 1 }}>{sentence(template.description || template.interpretations[0]?.reasoning || '')}</Typography>
          <Box component="pre" aria-label="Nuclei template source" sx={{ m: 0, fontSize: 12, lineHeight: 1.5 }}>{template.yaml}</Box>
        </>}
      </DialogContent>
      <DialogActions sx={{ py: 0.5 }}>
        <Button sx={compactButton} onClick={() => template && downloadText(`${template.name}-r${template.revision}.yaml`, template.yaml)}>Download YAML</Button>
        <Button sx={compactButton} onClick={() => open('templates')}>Close</Button>
      </DialogActions>
    </Dialog>
    {editing && <AttachDialog {...editing} deploymentId={row.deployment_id} onClose={() => setEditing(null)} />}
    {editLink && <LinkDialog record={editLink} deploymentId={row.deployment_id} onClose={() => setEditLink(null)} />}
  </Box>
}

function useSave(record: SoftwareRecord, onClose: () => void) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (dossier: SoftwareRecord['dossier']) => softwareApi.save(record, dossier),
    onSuccess: async updated => {
      qc.setQueryData(['software-detail', record.id], updated)
      await qc.invalidateQueries({ queryKey: ['software-deployments'] })
      onClose()
    },
  })
}

function LinkDialog({ record, deploymentId, onClose }: {record: SoftwareRecord; deploymentId: string; onClose: () => void}) {
  const [kind, setKind] = useState<RelatedLink['kind']>('source')
  const [title, setTitle] = useState('')
  const [url, setUrl] = useState('')
  const [description, setDescription] = useState('')
  const save = useSave(record, onClose)
  const submit = () => {
    const dossier = structuredClone(record.dossier)
    dossier.deployments.find(d => d.id === deploymentId)!.intelligence.related_links.push({ id: `link-${crypto.randomUUID()}`, kind, title, url, description })
    save.mutate(dossier)
  }
  return <Dialog open onClose={() => !save.isPending && onClose()} fullWidth maxWidth="sm">
    <DialogTitle>Add related link</DialogTitle><DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <TextField select label="Type" value={kind} onChange={e => setKind(e.target.value as RelatedLink['kind'])}>
        <MenuItem value="source">Source code</MenuItem><MenuItem value="binary">Binary or build artifact</MenuItem><MenuItem value="intel">CVE, exploit, vulnerability, or other intelligence</MenuItem>
      </TextField>
      <TextField label="Title" value={title} onChange={e => setTitle(e.target.value)} required />
      <TextField label="URL (http or https)" value={url} onChange={e => setUrl(e.target.value)} required />
      <TextField label="Details (one sentence)" value={description} onChange={e => setDescription(e.target.value)} />
      {save.error && <Alert severity="error">{save.error.message}</Alert>}
    </Stack></DialogContent><DialogActions><Button disabled={save.isPending} onClick={onClose}>Cancel</Button>
      <Button disabled={save.isPending || !title.trim() || !/^https?:\/\//.test(url)} onClick={submit}>Save link</Button></DialogActions>
  </Dialog>
}

function AttachDialog({ kind, record, deploymentId, artifact, onClose }: {
  kind: 'artifact' | 'template'; record: SoftwareRecord; deploymentId: string; artifact?: ResearchArtifact; onClose: () => void
}) {
  const qc = useQueryClient()
  const { me } = useAuth()
  const [name, setName] = useState(artifact?.filename ?? '')
  const [content, setContent] = useState(artifact?.content ?? '')
  const [description, setDescription] = useState(artifact?.description ?? '')
  const [summary, setSummary] = useState('')
  const [sourceUrl, setSourceUrl] = useState('')
  const [revision, setRevision] = useState('1')
  const [matcher, setMatcher] = useState('')
  const [knowledgeKind, setKnowledgeKind] = useState<VersionKnowledge['kind']>('range')
  const [values, setValues] = useState('')
  const [minimum, setMinimum] = useState('')
  const [maximum, setMaximum] = useState('')
  const [minInclusive, setMinInclusive] = useState(true)
  const [maxInclusive, setMaxInclusive] = useState(false)
  const [validation, setValidation] = useState('')
  const [error, setError] = useState('')
  const save = useMutation({ mutationFn: async () => {
    const dossier = structuredClone(record.dossier)
    const intel = dossier.deployments.find(d => d.id === deploymentId)!.intelligence
    const now = new Date().toISOString(), author = me?.user.username ?? 'Researcher'
    if (kind === 'artifact') {
      const file = { id: artifact?.id ?? `file-${crypto.randomUUID()}`, filename: name,
        description, content, added_by: author, added_at: now }
      if (artifact) intel.artifacts = intel.artifacts.map(a => a.id === artifact.id ? file : a)
      else intel.artifacts.push(file)
    }
    else intel.templates.push({ id: `template-${crypto.randomUUID()}`, name, revision, yaml: content,
      description: summary, source_url: sourceUrl,
      interpretations: [{ matcher, confidence: null,
        reasoning: description, confidence_basis: '', knowledge: {
          kind: knowledgeKind, values: knowledgeKind === 'range' ? [] : values.split(',').map(v => v.trim()).filter(Boolean),
          minimum: knowledgeKind === 'range' ? minimum : '', maximum: knowledgeKind === 'range' ? maximum : '',
          minimum_inclusive: minInclusive, maximum_inclusive: maxInclusive,
        } }], validation, submitted_by: author, submitted_at: now })
    return softwareApi.save(record, dossier)
  }, onSuccess: async updated => {
    qc.setQueryData(['software-detail', record.id], updated)
    await qc.invalidateQueries({ queryKey: ['software-deployments'] })
    onClose()
  } })
  const readFile = async (file?: File) => {
    if (!file) return
    const limit = kind === 'template' ? 200000 : 65536
    if (file.size > limit) { setError(`Choose a text file under ${Math.round(limit / 1024)} KB.`); return }
    const text = await file.text()
    if (text.includes('\0')) { setError('Attach a text artifact. Binary uploads are not available in this iteration.'); return }
    setError(''); if (artifact?.filename !== 'README.md') setName(file.name); setContent(text)
  }
  const submit = () => {
    if (!name.trim()) { setError('A name is required.'); return }
    if (kind === 'template') {
      if (!content.trim()) { setError('Nuclei YAML is required.'); return }
      if (!summary.trim()) { setError('Add a one-sentence description of what the template does.'); return }
      if (!revision.trim() || !matcher.trim()) { setError('Supply a revision and the matcher this interpretation belongs to.'); return }
      if (knowledgeKind === 'range' ? !minimum.trim() && !maximum.trim() : !values.trim()) { setError('Describe the version knowledge this match supports.'); return }
    }
    setError(''); save.mutate()
  }
  return <Dialog open onClose={() => !save.isPending && onClose()} fullWidth maxWidth="sm">
    <DialogTitle>{kind === 'template' ? 'Attach Nuclei template' : artifact ? `Edit ${artifact.filename}` : 'Add Intel file'}</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <Button component="label" variant="outlined" disabled={save.isPending}>Choose text file
        <input type="file" hidden accept={kind === 'template' ? '.yaml,.yml' : '.txt,.md,.json,.yaml,.yml,.csv,.http,.xml,.html,.log'}
          onChange={e => void readFile(e.target.files?.[0]).catch(err => setError(String(err)))} />
      </Button>
      <TextField label={kind === 'template' ? 'Template name' : 'Filename'} value={name} onChange={e => setName(e.target.value)} required disabled={artifact?.filename === 'README.md'} />
      {kind === 'artifact' && <Typography variant="caption">{README_GUIDANCE}</Typography>}
      <TextField label={kind === 'template' ? 'Nuclei YAML' : 'File contents'} value={content} onChange={e => setContent(e.target.value)} multiline minRows={5} required={kind === 'template'} />
      {kind === 'template' && <>
        <TextField label="Description (one sentence)" value={summary} onChange={e => setSummary(e.target.value)} required />
        <TextField label="Source URL (if downloaded)" value={sourceUrl} onChange={e => setSourceUrl(e.target.value)} helperText="Link to the original template; leave blank for an authored template." />
        <TextField label="Revision" value={revision} onChange={e => setRevision(e.target.value)} required />
        <TextField label="If this named matcher fires" value={matcher} onChange={e => setMatcher(e.target.value)} required />
        <TextField select label="What we would learn" value={knowledgeKind} onChange={e => setKnowledgeKind(e.target.value as VersionKnowledge['kind'])}>
          <MenuItem value="exact">One exact version</MenuItem><MenuItem value="family">A release family (e.g. 10.x)</MenuItem>
          <MenuItem value="range">A version range</MenuItem><MenuItem value="candidates">Several alternative versions</MenuItem>
        </TextField>
        {knowledgeKind === 'range' ? <>
          <Stack direction="row" spacing={1}>
            <TextField select label="Lower bound" value={String(minInclusive)} onChange={e => setMinInclusive(e.target.value === 'true')} sx={{ minWidth: 125 }}>
              <MenuItem value="true">At least (≥)</MenuItem><MenuItem value="false">Greater than (&gt;)</MenuItem>
            </TextField><TextField label="Minimum version" value={minimum} onChange={e => setMinimum(e.target.value)} fullWidth />
          </Stack>
          <Stack direction="row" spacing={1}>
            <TextField select label="Upper bound" value={String(maxInclusive)} onChange={e => setMaxInclusive(e.target.value === 'true')} sx={{ minWidth: 125 }}>
              <MenuItem value="false">Below (&lt;)</MenuItem><MenuItem value="true">At most (≤)</MenuItem>
            </TextField><TextField label="Maximum version" value={maximum} onChange={e => setMaximum(e.target.value)} fullWidth />
          </Stack>
        </> : <TextField label={knowledgeKind === 'candidates' ? 'Candidate versions, separated by commas' : 'Version / release family'} value={values} onChange={e => setValues(e.target.value)} required />}
        <TextField label="Reference builds tested and validation gaps" value={validation} onChange={e => setValidation(e.target.value)} multiline minRows={2} />
      </>}
      <TextField label={kind === 'template' ? 'Why does this match support that version knowledge?' : 'What this file contains'} value={description} onChange={e => setDescription(e.target.value)} multiline minRows={2} />
      {kind === 'template' && <Typography variant="caption" color="text.secondary">Saving attaches this revision and interpretation. It does not execute Nuclei or update the current version.</Typography>}
      {(error || save.error) && <Alert severity="error">{error || save.error?.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button disabled={save.isPending} onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={save.isPending} onClick={submit}>{save.isPending ? 'Saving…' : artifact ? 'Save file' : 'Attach'}</Button>
    </DialogActions>
  </Dialog>
}
