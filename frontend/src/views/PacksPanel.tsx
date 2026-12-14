import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Box, Button, Divider, IconButton, Stack, TextField,
  ToggleButton, ToggleButtonGroup, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddOutlined'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type LintFinding, type PackDetail, type PackDoc, type PackManifest,
  type PackUsage,
} from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { DataTable } from '../components/DataTable'
import { neon } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { CloneDialog, ImportDialog, LoadError, Loading } from './reportsWidgets'

/**
 * Report types: the authoring rules, versioned.
 *
 * The word on screen is "report type"; the table, the route and every
 * identifier behind this panel still say `pack`, and renaming those is a
 * migration, not a copy change.
 *
 * A compact TABLE of the types — name, how many reports use it, its
 * latest revision, when it last changed — and, for the one selected, a
 * detail pane with its four faces: its Documents (a path tree and a plain
 * monospace editor), its Rules (a small form, with the arbitrary JSON
 * under Advanced), its Validation, and its Usage and History.
 *
 * It used to be a column of cards beside a four-column authoring layout,
 * with the starters listed a second time underneath the types they had
 * already become. The cards said nothing the table cannot, and the
 * double listing read as "two of everything".
 *
 * A starter is read-only and says so; "Copy" makes an editable copy for
 * this engagement. Every save appends a revision and NEVER edits one, and
 * the detail says which reports are pinned to which revision, because "if
 * I change this, what does it affect?" is the question that decides
 * whether to change it at all. The answer is "nothing until each report is
 * upgraded" — which is why the Usage face names every report and the
 * revision it holds.
 *
 * The table is the DataTable the rest of the app uses, for the same reason
 * it is used everywhere: a table with a page of its own scrollbar is a
 * table you cannot reach the end of. It sits in a flex column beside the
 * detail pane and scrolls inside it.
 */

/** Which detail face is showing. The faces are the questions a type is
 *  edited to answer, and they are separate because they are read at
 *  different times: write in Documents, check in Rules, verify in
 *  Validation, and check the blast radius in Usage. */
const FACES = ['documents', 'rules', 'validation', 'usage'] as const
type Face = (typeof FACES)[number]

export function PacksPanel({ project }: { project: string }) {
  const { isAdmin } = useAuth()
  const canAddType = isAdmin(project)
  const qc = useQueryClient()
  const [selected, setSelected] = useState<number | null>(null)
  const [cloning, setCloning] = useState<number | null>(null)
  // The import dialog holds the file's TEXT, read before it opens: the
  // dialog then has a string to edit rather than a File handle that the
  // browser has already released.
  const [importText, setImportText] = useState<string | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const packs = useQuery({
    queryKey: ['report-packs', project],
    queryFn: () => api.reportPacks(project),
  })
  const detail = useQuery({
    queryKey: ['report-pack', selected],
    queryFn: () => api.reportPack(selected!),
    enabled: selected !== null,
  })

  const active = detail.data
  const canManage = !!active && !active.builtin
    && (active.project_code ? isAdmin(active.project_code) : isAdmin(project))

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['report-packs', project] })
    void qc.invalidateQueries({ queryKey: ['report-pack', selected] })
    void qc.invalidateQueries({ queryKey: ['pack-history', selected] })
    void qc.invalidateQueries({ queryKey: ['pack-usage', selected] })
  }

  const archive = useMutation({
    mutationFn: (id: number) => api.archivePack(id),
    onSuccess: () => { setSelected(null); refresh() },
  })

  /** The types are one list, starters included: a starter IS a type you
   *  can read and copy, and listing it twice made the store look like it
   *  held two of everything. */
  const rows = packs.data ?? []

  const columns: ColumnDef<PackDetail>[] = useMemo(() => [
    {
      field: 'name', headerName: 'Name', flex: 2, minWidth: 200,
      renderCell: (p) => (
        <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 0.8,
                   overflow: 'hidden', minWidth: 0 }}>
          <Typography onClick={() => setSelected(p.row.id)}
            sx={{ fontWeight: selected === p.row.id ? 700 : 400, color: neon.text,
                  cursor: 'pointer', overflow: 'hidden', textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap', '&:hover': { textDecoration: 'underline' } }}>
            {p.row.name}
          </Typography>
          {/* "Built-in" is a quiet fact, not a badge: the name is still
              the name, and this says the type cannot be edited here. */}
          {p.row.builtin && (
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted, whiteSpace: 'nowrap' }}>
              built-in
            </Typography>
          )}
          {!p.row.builtin && p.row.project_code && p.row.project_code !== project && (
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted, whiteSpace: 'nowrap' }}>
              {p.row.project_code}
            </Typography>
          )}
        </Box>
      ),
    },
    {
      field: 'usage', headerName: 'Used by', width: 132, type: 'number',
      renderCell: (p) => {
        const n = p.row.usage as number
        return (
          <Box sx={{ color: n ? neon.text : neon.muted }}>
            {n ? `${n} report${n === 1 ? '' : 's'}` : 'no reports'}
          </Box>
        )
      },
    },
    {
      field: 'latest_revision', headerName: 'Latest revision', width: 128,
      renderCell: (p) => (
        <Box sx={{ color: neon.muted }}>
          {p.row.latest_revision ? `revision ${p.row.latest_revision}` : 'no revision'}
        </Box>
      ),
    },
    {
      field: 'updated_at', headerName: 'Modified', width: 130,
      renderCell: (p) => <Tooltip title={new Date(p.row.updated_at).toLocaleString()}>
        <Box sx={{ color: neon.muted }}>{when(p.row.updated_at)}</Box></Tooltip>,
    },
    {
      field: 'id', headerName: '', width: 74, sortable: false, filterable: false,
      renderCell: (p) => (
        <Box onClick={(e) => e.stopPropagation()}>
          {canAddType && p.row.builtin && p.row.latest_revision_id ? (
            <Button size="small" onClick={() => setCloning(p.row.id)}
              sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label,
                    minWidth: 0, px: 0.5 }}>
              Copy
            </Button>
          ) : (
            <Button size="small" onClick={() => setSelected(p.row.id)}
              sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label,
                    minWidth: 0, px: 0.5 }}>
              {canAddType && !p.row.builtin ? 'Edit' : 'Open'}
            </Button>
          )}
        </Box>
      ),
    },
  ], [canAddType, project, selected])

  if (packs.isLoading) return <Box sx={{ p: 2 }}><Loading /></Box>
  if (packs.isError) return <Box sx={{ p: 2 }}><LoadError e={packs.error} /></Box>

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', px: 2, pt: 1, gap: 1.5 }}>
      {/* The types, as a table. Its toolbar carries the two things that
          add a type to this engagement: copy a starter, import an export.

          `height: '100%'` is the contract DataTable's own docstring asks
          for: inside a block parent it needs a definite height to fill, or
          its rows are clipped with no scrollbar. It is a flex column here,
          and the percentage is the belt to that braces — the same shape
          `test/logic.test.ts` checks every view for. */}
      <Box sx={{ flex: selected === null ? 1 : '0 0 46%', minWidth: 0, minHeight: 0,
                 height: '100%', display: 'flex', flexDirection: 'column' }}>
        <input ref={fileInput} type="file" accept=".json,application/json" hidden
          onChange={(e) => {
            const f = e.target.files?.[0]
            e.target.value = ''
            if (f) void f.text().then(setImportText)
          }} />
        <DataTable
          rows={rows}
          columns={columns}
          loading={packs.isLoading}
          tableId="report-types"
          note={rows.length ? undefined : 'No report types yet.'}
          extraActions={canAddType && (
            <Button size="small" onClick={() => fileInput.current?.click()}
              sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui }}>
              Import
            </Button>
          )}
        />
      </Box>

      {selected === null ? (
        <Box sx={{ width: 280, minWidth: 220, pt: 0.5 }}>
          <Typography sx={{ fontSize: TYPE.body, color: neon.muted, mb: 1 }}>
            A report type is the set of authoring rules a report follows:
            required sections, severity labels, language, and the template
            and voice documents. Select one to read it.
          </Typography>
          <Typography sx={{ fontSize: TYPE.label, fontWeight: 700, color: neon.text,
                            mb: 0.5 }}>
            Starters
          </Typography>
          <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 1 }}>
            Shipped read-only. <b>Copy</b> makes an editable copy for this
            engagement.
          </Typography>
          <Stack spacing={0.3}>
            {rows.filter((p) => p.builtin).map((p) => (
              <Stack key={p.id} direction="row" spacing={0.6} sx={{ alignItems: 'baseline' }}>
                <Typography onClick={() => setSelected(p.id)}
                  sx={{ fontSize: TYPE.body, flex: 1, color: neon.text, cursor: 'pointer',
                        overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        '&:hover': { textDecoration: 'underline' } }}>{p.name}</Typography>
                {canAddType && <Button size="small" disabled={!p.latest_revision_id}
                  onClick={() => setCloning(p.id)}
                  sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label,
                        minWidth: 0, px: 0.5 }}>
                  Copy
                </Button>}
              </Stack>
            ))}
          </Stack>
        </Box>
      ) : (
        <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
          {detail.isLoading && <Loading />}
          {detail.isError && <LoadError e={detail.error} />}
          {active && (
            <PackEditor key={active.id} pack={active}
              canManage={canManage} onChanged={refresh}
              onArchive={() => archive.mutate(active.id)}
              onClose={() => setSelected(null)} />
          )}
        </Box>
      )}

      {cloning !== null && (
        <CloneDialog source={cloning} project={project}
          onClose={() => setCloning(null)}
          onCloned={(id) => { setCloning(null); refresh(); setSelected(id) }} />
      )}
      {importText !== null && (
        <ImportDialog project={project} initial={importText}
          onClose={() => setImportText(null)}
          onImported={(id) => { setImportText(null); refresh(); setSelected(id) }} />
      )}
    </Box>
  )
}

/** "3h ago", for a column that is glanced at rather than read. The exact
 *  time is the title. */
function when(iso: string): string {
  const d = new Date(iso)
  const mins = Math.round((Date.now() - d.getTime()) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  if (mins < 60 * 24) return `${Math.round(mins / 60)}h ago`
  return d.toLocaleDateString()
}

/** Which top-level folder a document path belongs to, or '' for one at the
 *  root. The report type's own paths are its documents; the tree shows
 *  them grouped, because a type with twelve documents listed flat is a
 *  wall. */
function folderOf(path: string): string {
  const i = path.indexOf('/')
  return i > 0 ? path.slice(0, i) : ''
}

/** One report type, open in the detail pane.
 *
 *  The four faces are the questions a type is edited to answer, and the
 *  tabs stay visible whichever is showing so the answer to "is my edit
 *  valid" is not a walk back through a screen.
 *
 *  DRAFT STATE IS THE WHOLE POINT of the Rules face. The manifest's
 *  severities and its arbitrary `rules` are edited as JSON text, and a
 *  half-typed object is not JSON. An earlier version parsed on every
 *  keystroke and dropped what did not parse, which meant the moment you
 *  typed `{` the box emptied and the value was gone. The text is now the
 *  draft: it is kept exactly as typed, the parse error is shown inline
 *  beside it, and the save is refused until it parses — which is the same
 *  rule the server applies, said before the request.
 */
function PackEditor({ pack, canManage, onChanged, onArchive, onClose }: {
  pack: PackDetail; canManage: boolean
  onChanged: () => void; onArchive: () => void; onClose: () => void
}) {
  const [docs, setDocs] = useState<PackDoc[]>(pack.documents)
  const [manifest, setManifest] = useState<PackManifest>(pack.manifest)
  const [name, setName] = useState(pack.name)
  const [openDoc, setOpenDoc] = useState<string>(pack.documents[0]?.path ?? '')
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [addPath, setAddPath] = useState('')
  const [face, setFace] = useState<Face>('documents')
  // The JSON-as-typed, and whether it parses. `null` means "not touched
  // since load", and the box then shows the manifest's own value.
  const [severitiesText, setSeveritiesText] = useState<string | null>(null)
  const [rulesText, setRulesText] = useState<string | null>(null)
  const [advanced, setAdvanced] = useState(false)

  useEffect(() => {
    setDocs(pack.documents); setManifest(pack.manifest); setName(pack.name)
    setOpenDoc(pack.documents[0]?.path ?? ''); setNote(''); setErr(null)
    setSeveritiesText(null); setRulesText(null); setFace('documents')
  }, [pack.id, pack.latest_revision])

  const usage = useQuery({
    queryKey: ['pack-usage', pack.id],
    queryFn: () => api.packUsage(pack.id),
  })
  const history = useQuery({
    queryKey: ['pack-history', pack.id],
    queryFn: () => api.packHistory(pack.id),
  })

  const sevShown = severitiesText ?? JSON.stringify(manifest.severities)
  const rulesShown = rulesText ?? JSON.stringify(manifest.rules, null, 2)
  const sevError = parseProblem(sevShown, 'object')
  const rulesError = parseProblem(rulesShown, 'object')

  const dirty = useMemo(() => JSON.stringify(docs) !== JSON.stringify(pack.documents)
    || JSON.stringify(manifest) !== JSON.stringify(pack.manifest)
    || name !== pack.name, [docs, manifest, name, pack])

  const save = useMutation({
    mutationFn: () => api.appendPackRevision(pack.id, {
      name, manifest, documents: docs, note: note.trim() || undefined,
    }),
    onSuccess: () => {
      setNote(''); setErr(null)
      setSeveritiesText(null); setRulesText(null)
      // The usage counts, the revision history and the list's "latest
      // revision" column all read from this type; all of them are re-read
      // rather than assumed to be unchanged by an append.
      onChanged()
    },
    onError: (e) => setErr(e instanceof Error ? e.message : String(e)),
  })

  const doc = docs.find((d) => d.path === openDoc)
  const setDocText = (text: string) =>
    setDocs((cur) => cur.map((d) => d.path === openDoc ? { ...d, text } : d))

  // The tree: root documents first, then one group per top-level folder.
  // Built from the draft, so a path just added appears where it belongs.
  const folders = useMemo(() => {
    const m = new Map<string, PackDoc[]>()
    for (const d of docs) {
      const f = folderOf(d.path)
      m.set(f, [...(m.get(f) ?? []), d])
    }
    return [...m.entries()].sort((a, b) => (a[0] === '' ? -1 : b[0] === '' ? 1
      : a[0].localeCompare(b[0])))
  }, [docs])
  const [closed, setClosed] = useState<Record<string, boolean>>({})

  const errors = pack.lint.findings.filter((f) => f.severity === 'error').length
  const blockedByJson = !!sevError || !!rulesError

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'baseline', mb: 0.4 }}>
        <Typography sx={{ fontSize: TYPE.title, fontWeight: 700, color: neon.text,
                          overflow: 'hidden', textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap' }}>
          {pack.name}
        </Typography>
        <Typography sx={{ fontSize: TYPE.label, color: neon.muted, whiteSpace: 'nowrap' }}>
          {pack.builtin ? 'built-in · read-only'
            : pack.latest_revision ? `revision ${pack.latest_revision}` : 'no revision'}
        </Typography>
        <Box sx={{ flex: 1 }} />
        <Typography component="button" type="button" onClick={onClose}
          sx={{ border: 0, background: 'none', p: 0, cursor: 'pointer', font: 'inherit',
                fontSize: TYPE.label, color: neon.muted, '&:hover': { color: neon.text } }}>
          Close
        </Typography>
      </Stack>
      {!canManage && !pack.builtin && (
        <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 0.4 }}>
          Read-only: editing a report type takes an admin on its project.
        </Typography>
      )}
      {pack.builtin && (
        <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 0.4 }}>
          This is a starter: read what it asks for, then copy it into this
          engagement to change anything. Reports pinned to the starter keep
          the rules they were written under.
        </Typography>
      )}

      <ToggleButtonGroup size="small" exclusive value={face}
        onChange={(_, v: Face | null) => v && setFace(v)}
        sx={{ mb: 0.6, alignSelf: 'flex-start' }}>
        {FACES.map((f) => (
          <ToggleButton key={f} value={f}
            sx={{ px: 1.2, py: 0.15, fontSize: TYPE.label, textTransform: 'none',
                  color: neon.muted, borderColor: alpha(neon.purple, 0.35),
                  '&.Mui-selected': { color: neon.text, bgcolor: alpha(neon.text, 0.08) } }}>
            {f === 'documents' ? `Documents (${docs.length})`
              : f === 'rules' ? 'Rules'
              : f === 'validation' ? (errors ? `Validation · ${errors} error${errors === 1 ? '' : 's'}` : 'Validation')
              : `Usage (${usage.data?.length ?? pack.usage})`}
          </ToggleButton>
        ))}
      </ToggleButtonGroup>

      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        {face === 'documents' && (
          <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.2 }}>
            {/* Path tree */}
            <Box sx={{ width: 210, minWidth: 160, display: 'flex', flexDirection: 'column' }}>
              <Box sx={{ flex: 1, overflow: 'auto' }}>
                {folders.map(([folder, list]) => (
                  <Box key={folder || '(root)'} sx={{ mb: 0.4 }}>
                    {folder !== '' && (
                      <Stack direction="row" spacing={0.2} sx={{ alignItems: 'center', cursor: 'pointer' }}
                        onClick={() => setClosed((c) => ({ ...c, [folder]: !c[folder] }))}>
                        {closed[folder]
                          ? <ChevronRightIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
                          : <ExpandMoreIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />}
                        <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                          {folder}/
                        </Typography>
                      </Stack>
                    )}
                    {!closed[folder] && list.map((d) => (
                      <Stack key={d.path} direction="row" spacing={0.2}
                        sx={{ alignItems: 'center', py: 0.1,
                              pl: folder !== '' ? 2 : 0 }}>
                        <Typography onClick={() => setOpenDoc(d.path)}
                          sx={{ fontSize: TYPE.body, flex: 1, cursor: 'pointer',
                            color: openDoc === d.path ? neon.text : neon.muted,
                            fontWeight: openDoc === d.path ? 700 : 400,
                            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                          title={d.path}>
                          {folder !== '' ? d.path.slice(folder.length + 1) : d.path}
                        </Typography>
                        {canManage && (
                          <Tooltip title={`Remove ${d.path} from the draft`}>
                            <IconButton size="small" sx={{ p: 0.2 }} aria-label="Remove document"
                              onClick={() => {
                                setDocs((cur) => cur.filter((x) => x.path !== d.path))
                                if (openDoc === d.path) setOpenDoc('')
                              }}>
                              <DeleteIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
                            </IconButton>
                          </Tooltip>
                        )}
                      </Stack>
                    ))}
                  </Box>
                ))}
                {docs.length === 0 && (
                  <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                    No documents.
                  </Typography>
                )}
              </Box>
              {canManage && (
                <Stack direction="row" spacing={0.4} sx={{ mt: 0.5 }}>
                  <TextField size="small" fullWidth placeholder="path.md" value={addPath}
                    onChange={(e) => setAddPath(e.target.value)}
                    slotProps={{ input: { sx: { fontSize: TYPE.label, height: 26 } } }} />
                  <IconButton size="small" aria-label="Add document" onClick={() => {
                    const p = addPath.trim()
                    if (!p) return
                    if (docs.some((d) => d.path === p)) return
                    setDocs((cur) => [...cur, { path: p, text: '' }])
                    setOpenDoc(p); setAddPath('')
                  }}><AddIcon sx={{ fontSize: ICON.control, color: neon.muted }} /></IconButton>
                </Stack>
              )}
            </Box>

            {/* The document: plain monospace, nothing else around it. */}
            <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 0.4 }}>
                {openDoc || 'no document selected'}
              </Typography>
              <TextField multiline fullWidth value={doc?.text ?? ''}
                onChange={(e) => setDocText(e.target.value)}
                disabled={!canManage}
                placeholder={canManage ? 'Write the document here.'
                  : 'Read-only. Copy this report type to change it.'}
                slotProps={{ input: { sx: {
                  fontFamily: 'inherit', fontSize: TYPE.cell, lineHeight: 1.55,
                  alignItems: 'flex-start', overflow: 'auto',
                } } }}
                sx={{ flex: 1, minHeight: 0, '& .MuiInputBase-root': { height: '100%' } }} />
            </Box>
          </Box>
        )}

        {face === 'rules' && (
          <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto' }}>
            <Stack spacing={1} sx={{ maxWidth: 560 }}>
              <TextField size="small" fullWidth label="Name" value={name}
                disabled={!canManage} onChange={(e) => setName(e.target.value)} />
              <TextField size="small" fullWidth label="Summary" multiline minRows={2}
                value={manifest.summary} disabled={!canManage}
                onChange={(e) => setManifest({ ...manifest, summary: e.target.value })}
                helperText="What the report type is for. The authoring agent reads this first." />
              <TextField size="small" fullWidth label="Required sections (one per line)"
                multiline minRows={3} value={manifest.required_sections.join('\n')}
                disabled={!canManage}
                onChange={(e) => setManifest({ ...manifest,
                  required_sections: e.target.value.split('\n') })} />
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mt: -0.5 }}>
                A section is matched on the start of a heading, so
                &ldquo;Impact and severity for the portal&rdquo; satisfies
                &ldquo;Impact and severity&rdquo;. Blanks are ignored by the
                lint, not removed here — a half-typed line is kept until you
                finish it.
              </Typography>
              <Stack direction="row" spacing={1}>
                <TextField size="small" label="Language" value={manifest.language}
                  disabled={!canManage}
                  onChange={(e) => setManifest({ ...manifest, language: e.target.value })} />
                <TextField size="small" label="Spelling" value={manifest.spelling}
                  disabled={!canManage} fullWidth
                  onChange={(e) => setManifest({ ...manifest, spelling: e.target.value })} />
              </Stack>
              <TextField size="small" fullWidth label="Severity labels (JSON)"
                value={sevShown}
                disabled={!canManage}
                error={!!sevError}
                onChange={(e) => {
                  setSeveritiesText(e.target.value)
                  const v = parseJson(e.target.value, 'object')
                  if (!v.error) setManifest({ ...manifest, severities: v.value as Record<string, string> })
                }}
                helperText={sevError
                  ?? 'critical / high / medium / low / info, renamed for this customer'} />

              <Typography component="button" type="button"
                onClick={() => setAdvanced(!advanced)}
                sx={{ border: 0, background: 'none', p: 0, cursor: 'pointer',
                      font: 'inherit', fontSize: TYPE.label, color: neon.muted,
                      textAlign: 'left', alignSelf: 'flex-start' }}>
                {advanced ? '▾ Advanced' : '▸ Advanced'}
              </Typography>
              {advanced && (
                <>
                  <TextField size="small" fullWidth label="Other rules (JSON)"
                    value={rulesShown}
                    disabled={!canManage}
                    error={!!rulesError}
                    onChange={(e) => {
                      setRulesText(e.target.value)
                      const v = parseJson(e.target.value, 'object')
                      if (!v.error) setManifest({ ...manifest, rules: v.value as Record<string, unknown> })
                    }}
                    helperText={rulesError
                      ?? 'Everything the form above does not name. An object; an empty object is fine.'}
                    multiline minRows={6}
                    slotProps={{ input: { sx: { fontFamily: 'inherit', fontSize: TYPE.cell } } }} />
                </>
              )}
            </Stack>
          </Box>
        )}

        {face === 'validation' && (
          <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto' }}>
            <PackLint findings={pack.lint.findings} />
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mt: 1 }}>
              Checked against the newest revision the server holds. A
              report type is copied into other engagements, so an error here
              travels with it; a warning does not block anything.
            </Typography>
          </Box>
        )}

        {face === 'usage' && (
          <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.6 }}>
            <Box sx={{ flex: 1.2, minWidth: 0, overflow: 'auto' }}>
              <Typography sx={faceHead}>Reports pinned to this type</Typography>
              {usage.isLoading && <Loading />}
              {usage.isError && <LoadError e={usage.error} />}
              {usage.isSuccess && (usage.data ?? []).length === 0 && (
                <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
                  No report uses this type. Changing it affects nothing already
                  written.
                </Typography>
              )}
              <Stack spacing={0.3}>
                {(usage.data ?? []).map((u: PackUsage) => (
                  <Stack key={u.report_id} direction="row" spacing={0.6}
                    sx={{ alignItems: 'baseline' }}>
                    <Typography sx={{ fontSize: TYPE.body, flex: 1, color: neon.text,
                      overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                      title={u.title}>{u.title}</Typography>
                    <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                      revision {u.pack_revision}
                    </Typography>
                    {u.behind && u.latest != null && (
                      <Typography sx={{ fontSize: TYPE.label, color: neon.yellow }}
                        title="Pinned to an older revision. It keeps those rules until somebody upgrades it explicitly.">
                        behind revision {u.latest}
                      </Typography>
                    )}
                  </Stack>
                ))}
              </Stack>
            </Box>
            <Box sx={{ flex: 1, minWidth: 0, overflow: 'auto',
                       borderLeft: `1px solid ${alpha(neon.purple, 0.25)}`, pl: 1.4 }}>
              <Typography sx={faceHead}>Revision history</Typography>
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
            </Box>
          </Box>
        )}
      </Box>

      {canManage && (
        <>
          <Divider sx={{ borderColor: alpha(neon.purple, 0.25), mt: 0.8 }} />
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center', pt: 0.8 }}>
            <TextField size="small" label="Change note" value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="what changed and why"
              sx={{ flex: 1, maxWidth: 380 }} />
            {blockedByJson && (
              <Typography sx={{ fontSize: TYPE.label, color: neon.red }}>
                Fix the JSON to save
              </Typography>
            )}
            {err && <Typography sx={{ fontSize: TYPE.label, color: neon.red }}>{err}</Typography>}
            <Box sx={{ flex: 1 }} />
            <Button size="small" variant="outlined" disabled={!dirty || save.isPending || blockedByJson}
              onClick={() => save.mutate()}
              sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5),
                    textTransform: 'none', fontSize: TYPE.ui }}>
              {save.isPending ? 'Saving…'
                : `Save as revision ${(pack.latest_revision ?? 0) + 1}`}
            </Button>
            <Tooltip title={pack.usage
              ? `${pack.usage} report(s) still pin this type — upgrade them first`
              : 'Archive this report type'}>
              <span>
                <Button size="small" onClick={onArchive}
                  disabled={pack.usage > 0}
                  sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui }}>
                  Archive
                </Button>
              </span>
            </Tooltip>
          </Stack>
        </>
      )}
    </Box>
  )
}

const faceHead = {
  fontSize: TYPE.label, fontWeight: 700, color: neon.text, mb: 0.5,
} as const

/** Parse JSON for a text box, keeping what was typed regardless.
 *
 *  Returns `{ error }` for anything that is not the expected shape, so
 *  the caller shows the reason beside the box rather than guessing. The
 *  message is the parser's own: "Unexpected end of JSON input" is what
 *  tells somebody they are mid-keystroke. */
function parseJson(text: string, want: 'object'): { value?: unknown; error?: string } {
  if (!text.trim()) return { value: {}, error: undefined }
  try {
    const v = JSON.parse(text)
    if (want === 'object' && (v === null || typeof v !== 'object' || Array.isArray(v))) {
      return { error: 'This must be a JSON object, e.g. {"critical": "Critical"}.' }
    }
    return { value: v }
  } catch (e) {
    return { error: e instanceof Error ? `Not valid JSON: ${e.message}` : 'Not valid JSON.' }
  }
}
function parseProblem(text: string, want: 'object'): string | null {
  return parseJson(text, want).error ?? null
}

/** Every finding a report type's documents have, in full.
 *
 *  This used to stop at eight. A type with nine problems said nine and
 *  showed eight, and the ninth is the one nobody fixes — and unlike a
 *  report, a report type is copied into other engagements, so its
 *  problems travel. The list is per-document and named, because "line 4"
 *  in a type with twelve documents does not say which one. */
function PackLint({ findings }: { findings: LintFinding[] }) {
  const errors = findings.filter((f) => f.severity === 'error')
  if (findings.length === 0) {
    return (
      <Typography sx={{ fontSize: TYPE.body, color: neon.green }}>
        Clean: no secrets, private addresses or internal references in any
        document.
      </Typography>
    )
  }
  // `rule` is the document path for a pack finding; see lint_pack_docs.
  const byDoc = new Map<string, LintFinding[]>()
  for (const f of findings) byDoc.set(f.rule, [...(byDoc.get(f.rule) ?? []), f])
  return (
    <Stack spacing={0.8}>
      {[...byDoc.entries()].map(([docPath, list]) => (
        <Box key={docPath}>
          <Typography sx={{ fontSize: TYPE.label, fontWeight: 700, color: neon.text }}>
            {docPath}
          </Typography>
          <Stack spacing={0.4}>
            {list.map((f, i) => (
              <Box key={i}>
                <Typography sx={{ fontSize: TYPE.label,
                  color: f.severity === 'error' ? neon.red : neon.yellow }}>
                  {f.line ? `line ${f.line} · ` : ''}{f.severity}
                </Typography>
                <Typography sx={{ fontSize: TYPE.label, color: neon.muted, lineHeight: 1.4 }}>
                  {f.message}
                </Typography>
                {f.excerpt && (
                  <Typography sx={{ fontSize: TYPE.micro, color: alpha(neon.muted, 0.9),
                    whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{f.excerpt}</Typography>
                )}
              </Box>
            ))}
          </Stack>
        </Box>
      ))}
      {errors.length > 0 && (
        <Typography sx={{ fontSize: TYPE.label, color: neon.red }}>
          {errors.length} error{errors.length === 1 ? '' : 's'}. A report type is
          copied and shared between engagements, so these matter.
        </Typography>
      )}
    </Stack>
  )
}
