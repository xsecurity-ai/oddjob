import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, IconButton, Menu, MenuItem, Stack, TextField,
  ToggleButton, ToggleButtonGroup, Tooltip, Typography, alpha,
} from '@mui/material'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import SaveIcon from '@mui/icons-material/SaveOutlined'
import EditIcon from '@mui/icons-material/EditOutlined'
import CloseIcon from '@mui/icons-material/Close'
import AttachIcon from '@mui/icons-material/AttachFileOutlined'
import ImageIcon from '@mui/icons-material/ImageOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, type LintFinding, type ReportTarget } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useLive } from '../lib/useLive'
import { MarkdownView, outline, sectionEnds } from '../components/reportMarkdown'
import { neon } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { SHARE, lintLabel } from './ReportsView'
import { DownloadMenu, LoadError, Loading, SeverityPicker, TargetPicker } from './reportsWidgets'
import { ActivityPanel, AttachmentsPanel, HistoryPanel } from './ReportPanels'

/**
 * One report, open for work.
 *
 * Read first. Preview while editing still shows the unsaved draft, so it
 * keeps the writing controls and is distinct from leaving the editor.
 *
 * The save is optimistic-concurrency: the markdown goes with the revision it
 * was loaded at, and a mismatch is a 409. On a 409 the editor KEEPS the
 * user's text on screen — throwing away ten minutes of typing because
 * somebody else saved is the failure this feature exists to avoid — and
 * offers Reload (theirs) or Restore (mine, as a new revision on top).
 */

const MODES = ['write', 'split', 'preview'] as const
type Mode = (typeof MODES)[number]
const PANES = ['files', 'history', 'activity', 'outline', 'validation'] as const
type Pane = (typeof PANES)[number]
const paneLabels = { files: 'Attachments', history: 'History', activity: 'Activity',
  outline: 'Outline', validation: 'Validation' }
function requestedPane(value?: string | null) {
  return PANES.find((p) => p === value) ?? null
}

export function ReportEditor({ id, project, initialPane, onClose }: {
  id: number
  project: string
  initialPane?: string | null
  onClose: () => void
}) {
  const { canWrite } = useAuth()
  const qc = useQueryClient()
  useLive(true)
  const writable = canWrite(project)

  const detail = useQuery({
    queryKey: ['report', id],
    queryFn: () => api.report(id),
  })
  const storage = useQuery({ queryKey: ['report-blob-storage'], queryFn: api.blobStorage })

  // The draft: null means "unchanged from the server". Keeping it as a
  // nullable DRAFT rather than mirroring the server value is what makes
  // "dirty" a fact rather than a comparison of two strings that can drift.
  const [draft, setDraft] = useState<string | null>(null)
  const [titleDraft, setTitleDraft] = useState<string | null>(null)
  const [severityDraft, setSeverityDraft] = useState<string | null | undefined>(undefined)
  const [targetsDraft, setTargetsDraft] = useState<ReportTarget[] | null>(null)
  const [note, setNote] = useState('')
  const [mode, setMode] = useState<Mode | 'read'>('read')
  const [panel, setPanel] = useState<Pane | null>(() => requestedPane(initialPane))
  const previewRef = useRef<HTMLDivElement>(null)
  const [conflict, setConflict] = useState<{ current: number; base: number } | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [downloading, setDownloading] = useState(false)
  const [moreAt, setMoreAt] = useState<HTMLElement | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const imageInput = useRef<HTMLInputElement>(null)
  const [uploading, setUploading] = useState(false)
  const uploadInFlight = useRef(false)
  const [baseRevision, setBaseRevision] = useState<number | null>(null)
  const textRef = useRef<HTMLTextAreaElement>(null)

  const r = detail.data
  const markdown = draft ?? r?.markdown ?? ''
  const title = titleDraft ?? r?.title ?? ''
  const dirty = draft !== null || titleDraft !== null || severityDraft !== undefined || targetsDraft !== null

  const refreshStatus = () => Promise.all([
    qc.invalidateQueries({ queryKey: ['report', id] }),
    qc.invalidateQueries({ queryKey: ['reports'] }),
    qc.invalidateQueries({ queryKey: ['report-events', id] }),
  ])
  const review = useMutation({
    mutationFn: (decision: { approved: boolean; expected_revision: number }) => api.reviewReport(id, decision),
    onSettled: refreshStatus,
  })
  const share = useMutation({
    mutationFn: (decision: { shared: boolean; expected_revision: number }) => api.shareReport(id, decision),
    onSettled: refreshStatus,
  })
  const { reset: resetShare } = share

  // A different report open in the same pane starts clean.
  useEffect(() => {
    setDraft(null); setTitleDraft(null); setNote(''); setConflict(null)
    setSeverityDraft(undefined); setTargetsDraft(null)
    setSaveError(null); setUploadError(null)
    resetShare()
    setBaseRevision(null)
    setMode('read')
  }, [id, resetShare])
  useEffect(() => { setPanel(requestedPane(initialPane)) }, [id, initialPane])

  const lint = useMemo<LintFinding[]>(() => r?.lint?.findings ?? [], [r])
  const headOutline = useMemo(() => outline(markdown), [markdown])

  // An attachment's path -> object URL, for the preview. Built lazily as
  // images appear in the markdown, and cached so re-render does not refetch.
  const [fileUrls, setFileUrls] = useState<Record<string, string>>({})
  useEffect(() => {
    if (!r) return
    let cancelled = false
    for (const f of r.files_detail) {
      if (fileUrls[f.path] || !f.mime.startsWith('image/')) continue
      void api.reportFileBlob(r.id, f.id).then((blob) => {
        if (cancelled) return
        setFileUrls((prev) => prev[f.path]
          ? prev : { ...prev, [f.path]: URL.createObjectURL(blob) })
      }).catch(() => undefined)
    }
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [r?.id, r?.files_detail.length])
  const resolveImage = useCallback((src: string) => {
    const clean = src.replace(/^\.\//, '')
    return fileUrls[clean] ?? null
  }, [fileUrls])

  // The revision this draft is being written ON TOP OF. Normally the one
  // loaded; on a conflict, "keep mine" moves it to whatever landed, so the
  // save appends over it instead of overwriting it. Moving it forward is a
  // deliberate act by somebody who has SEEN the conflict -- never guessed.
  const save = useMutation({
    mutationFn: (revision?: number) => {
      if (!r) throw new Error('report not loaded')
      return api.saveReport(r.id, {
        expected_revision: revision ?? baseRevision ?? r.revision,
        title: titleDraft ?? undefined,
        markdown: draft ?? undefined,
        change_note: note.trim() || undefined,
        severity: severityDraft,
        target_ids: targetsDraft?.flatMap(t => t.id === null ? [] : [t.id]),
      })
    },
    onSuccess: (next) => {
      setBaseRevision(null)
      setDraft(null); setTitleDraft(null); setNote(''); setConflict(null)
      setSeverityDraft(undefined); setTargetsDraft(null)
      setSaveError(null)
      qc.setQueryData(['report', id], next)
      void qc.invalidateQueries({ queryKey: ['reports'] })
      void qc.invalidateQueries({ queryKey: ['report-revisions', id] })
      // The list's title, lint counts and modified time all come from the
      // server's read of this save, and the usage counts of the report
      // type it pins do not change -- but the report type's "used by"
      // count is read from the same rows, so it is re-read rather than
      // assumed.
      void qc.invalidateQueries({ queryKey: ['pack-usage'] })
    },
    onError: async (e) => {
      if (e instanceof ApiError && e.status === 409 && r) {
        try {
          const current = await api.report(id)
          qc.setQueryData(['report', id], current)
          setConflict({ current: current.revision, base: baseRevision ?? r.revision })
          return
        } catch {
          // Keep the draft if reloading the latest revision fails.
        }
      }
      setSaveError(e instanceof Error ? e.message : String(e))
    },
  })

  const restore = useMutation({
    mutationFn: (revision: number) => api.restoreReport(id, revision, r!.revision),
    onSuccess: (next) => {
      setBaseRevision(null)
      setDraft(null); setTitleDraft(null); setConflict(null)
      setSeverityDraft(undefined); setTargetsDraft(null)
      qc.setQueryData(['report', id], next)
      void qc.invalidateQueries({ queryKey: ['report-revisions', id] })
      void qc.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (e) => setSaveError(e instanceof Error ? e.message : String(e)),
  })

  const detach = useMutation({
    mutationFn: (fileId: number) => api.detachReportFile(id, fileId, r!.revision),
    onSuccess: () => Promise.all([
      qc.invalidateQueries({ queryKey: ['report', id] }),
      qc.invalidateQueries({ queryKey: ['report-revisions', id] }),
      qc.invalidateQueries({ queryKey: ['report-events', id] }),
      qc.invalidateQueries({ queryKey: ['reports'] }),
    ]),
    onError: (e) => setUploadError(e instanceof Error ? e.message : String(e)),
  })

  const lintNow = useMutation({
    mutationFn: () => api.lintReport(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['report', id] }),
  })

  const upgrade = useMutation({
    mutationFn: (packRevision: number) =>
      api.upgradeReportPack(id, packRevision, r!.revision),
    onSuccess: (next) => {
      // The upgrade appends a revision pinning a NEWER type revision. It
      // is the only path that moves the pin, and the panel's own history
      // and usage lists have to be re-read after it.
      qc.setQueryData(['report', id], next)
      void qc.invalidateQueries({ queryKey: ['reports'] })
      void qc.invalidateQueries({ queryKey: ['report-revisions', id] })
      void qc.invalidateQueries({ queryKey: ['pack-history'] })
      void qc.invalidateQueries({ queryKey: ['pack-usage'] })
    },
    onError: (e) => setSaveError(e instanceof Error ? e.message : String(e)),
  })

  const upload = async (file: File, kind: 'image' | 'attachment') => {
    if (!r || uploadInFlight.current) return
    uploadInFlight.current = true
    setUploading(true)
    setUploadError(null)
    try {
      const expected = baseRevision ?? r.revision
      const attachment = await api.attachReportFile(id, file, kind, expected)
      setBaseRevision((base) => base === expected ? attachment.revision : base)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['report', id] }),
        qc.invalidateQueries({ queryKey: ['report-revisions', id] }),
        qc.invalidateQueries({ queryKey: ['report-events', id] }),
        qc.invalidateQueries({ queryKey: ['reports'] }),
      ])
      return attachment
    } catch (e) {
      setUploadError(e instanceof Error ? e.message : String(e))
    } finally {
      uploadInFlight.current = false
      setUploading(false)
    }
  }

  // Paste an image straight into the editor. This is how a screenshot
  // actually arrives, and making it a second trip to an upload button is
  // how people end up with the wrong revision's file.
  const onPaste = (e: React.ClipboardEvent<HTMLDivElement>) => {
    const item = [...e.clipboardData.items].find((i) => i.kind === 'file'
      && i.type.startsWith('image/'))
    if (!item) return
    const file = item.getAsFile()
    if (!file || !r) return
    e.preventDefault()
    void upload(file, 'image').then((attachment) => {
      if (!attachment) return
      setBaseRevision((base) => base ?? attachment.revision)
      setDraft((cur) => `${cur ?? r.markdown}\n\n![](${attachment.path})\n`)
    })
  }

  useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])

  // Ctrl/Cmd-S saves; without it every keyboard habit lands on the browser.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault()
        if (writable && dirty && r && !conflict && !save.isPending) save.mutate()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [writable, dirty, r, conflict, save])

  /** Select a heading's whole section in the editor, so a click in the
   *  outline puts the text where it is being read. A caret alone would
   *  scroll the right place and leave nothing visible about what was
   *  picked. */
  const jumpTo = (index: number) => {
    const el = textRef.current
    const head = headOutline[index]
    previewRef.current?.querySelectorAll('h2,h3,h4,h5,h6')[index]?.scrollIntoView({ block: 'start' })
    if (!el || !head) return
    const lines = markdown.split('\n')
    const end = Math.max(head.line, sectionEnds(headOutline, lines.length)[index])
    const start = lines.slice(0, head.line - 1).join('\n').length + (head.line > 1 ? 1 : 0)
    const stop = lines.slice(0, end).join('\n').length
    requestAnimationFrame(() => {
      el.focus()
      el.setSelectionRange(start, stop)
      const perLine = el.scrollHeight / Math.max(lines.length, 1)
      el.scrollTop = Math.max(0, (head.line - 2) * perLine)
    })
  }

  if (detail.isLoading) {
    return <Box sx={{ p: 3 }}><Loading /></Box>
  }
  if (detail.isError || !r) {
    return (
      <Box sx={{ p: 3 }}>
        <LoadError e={detail.error ?? new Error('report not found')} />
        <Button onClick={onClose} sx={{ mt: 1, color: neon.muted }}>Back to reports</Button>
      </Box>
    )
  }

  const l = lintLabel(r)
  const s = SHARE[r.share_state] ?? SHARE['']
  const blocked = r.lint_errors > 0
  const editing = writable && mode !== 'read'
  const hasIssues = blocked || r.lint_warnings > 0
  const actionStyle = { fontSize: TYPE.ui, textTransform: 'none' } as const
  const leave = () => !dirty || window.confirm('Discard unsaved report changes?')

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1, px: 2, py: 1.2,
        borderBottom: `1px solid ${alpha(neon.muted, 0.2)}` }}>
        <Tooltip title="Back to reports">
          <IconButton size="small" onClick={() => { if (leave()) onClose() }}
            aria-label="Back to reports" sx={{ color: neon.muted }}>
            <ArrowBackIcon sx={{ fontSize: ICON.control }} />
          </IconButton>
        </Tooltip>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          {editing ? (
            <TextField variant="standard" fullWidth value={title} placeholder="Untitled report"
              onChange={(e) => {
                setBaseRevision((base) => base ?? r.revision)
                setTitleDraft(e.target.value)
              }}
              slotProps={{ htmlInput: { 'aria-label': 'Report title' }, input: {
                readOnly: save.isPending, sx: { fontSize: TYPE.title, fontWeight: 600, color: neon.text },
              } }} />
          ) : (
            <Typography noWrap title={title} sx={{ fontSize: TYPE.title, fontWeight: 600 }}>
              {title || 'Untitled report'}
            </Typography>
          )}
          <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', columnGap: 1.5,
            fontSize: TYPE.label, color: neon.muted }}>
            <span>Revision {r.revision || '—'}</span>
            <span>{r.number ? `${r.project_code}-${String(r.number).padStart(3, '0')}` : 'Unnumbered'}</span>
            <span>{r.pack_name ?? 'No type'} · {r.severity ?? 'Unrated'}</span>
            <span>Created {new Date(r.created_at).toLocaleDateString()}</span>
            {!writable && <span>Read-only</span>}
            {dirty && <Box component="span" sx={{ color: neon.yellow }}>Unsaved changes</Box>}
            {hasIssues && (
              <Box component="button" type="button" onClick={() => setPanel('validation')}
                sx={{ border: 0, background: 'none', cursor: 'pointer', p: 0,
                  font: 'inherit', fontWeight: 700, color: l.color, '&:hover': { textDecoration: 'underline' } }}>
                 {l.label} · View checks
              </Box>
            )}
          </Stack>
        </Box>
         <Button size="small" sx={actionStyle} startIcon={<AttachIcon />} aria-expanded={panel === 'files'}
           onClick={() => setPanel(panel === 'files' ? null : 'files')}>
           Attachments{r.files_detail.length > 0 ? ` (${r.files_detail.length})` : ''}
         </Button>
         <Button size="small" variant="outlined" sx={actionStyle} disabled={blocked || !r.revision}
           href={api.reportPdfUrl(r.id, r.revision)} download>Download PDF</Button>
         <Button size="small" endIcon={<ExpandMoreIcon />} aria-haspopup="menu"
          aria-expanded={!!moreAt} onClick={(e) => setMoreAt(e.currentTarget)}
          sx={{ ...actionStyle, color: neon.text }}>Actions</Button>
        {editing ? (
          <>
            <Button size="small" sx={{ ...actionStyle, color: neon.muted }} disabled={save.isPending}
              onClick={() => {
                if (!leave()) return
                 setDraft(null); setTitleDraft(null); setNote(''); setConflict(null)
                setSeverityDraft(undefined); setTargetsDraft(null)
                setBaseRevision(null); setSaveError(null); setMode('read')
              }}>{dirty ? 'Discard' : 'Done'}</Button>
            <Tooltip title="Save (Ctrl/Cmd-S)">
              <span><Button size="small" variant="contained" sx={actionStyle}
                disabled={!dirty || save.isPending || !!conflict}
                startIcon={<SaveIcon />} onClick={() => save.mutate()}>
                {save.isPending ? 'Saving…' : 'Save'}
              </Button></span>
            </Tooltip>
          </>
        ) : writable && (
          <Button size="small" variant="contained" startIcon={<EditIcon />}
            onClick={() => setMode('write')} sx={actionStyle}>Edit</Button>
        )}
      </Stack>

      <Stack direction="row" useFlexGap spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap', px: 2, py: 0.8 }}>
        <Box sx={{ flex: '1 1 240px' }}>
          {editing ? <TargetPicker project={project} value={targetsDraft ?? r.targets} disabled={save.isPending}
            onChange={value => { setBaseRevision(base => base ?? r.revision); setTargetsDraft(value) }} />
            : <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>Targets: {r.targets.map(t => t.label).join(', ') || 'Unlinked'}</Typography>}
        </Box>
        {editing && <SeverityPicker value={severityDraft === undefined ? r.severity : severityDraft} disabled={save.isPending}
          onChange={value => { setBaseRevision(base => base ?? r.revision); setSeverityDraft(value) }} />}
      </Stack>

      {r.revision > 0 && <Box component="section" aria-labelledby="report-review-sharing"
        sx={{ mx: 2, mb: 1, p: 1.25, border: `1px solid ${alpha(neon.muted, 0.28)}`, borderRadius: 1 }}>
        <Typography component="h2" id="report-review-sharing" sx={{ fontSize: TYPE.body, fontWeight: 700, mb: 0.8 }}>
          Review &amp; sharing <Box component="span" sx={{ color: neon.muted, fontWeight: 400 }}>· Revision {r.revision}</Box>
        </Typography>
        {writable && dirty && <Typography sx={{ fontSize: TYPE.label, color: neon.yellow, mb: 0.8 }}>
          Save or discard your changes before updating review or sharing.
        </Typography>}
        <Box sx={{ display: 'grid', gap: 1.5, gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' } }}>
          <Box>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>Human review</Typography>
            <Typography role="status" sx={{ fontSize: TYPE.body, fontWeight: 600, color: r.approved ? neon.green : neon.text }}>
              {r.approved ? `Approved${r.reviewed_by ? ` by ${r.reviewed_by}` : ''}` : 'Needs review'}
            </Typography>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>Edits require fresh approval.</Typography>
            {writable && <Button size="small" variant={r.approved ? 'outlined' : 'contained'}
              disabled={dirty || review.isPending} sx={{ ...actionStyle, mt: 0.7 }}
              onClick={() => review.mutate({ approved: !r.approved, expected_revision: r.revision })}>
              {review.isPending ? 'Saving…' : r.approved ? 'Revoke approval' : 'Approve this revision'}
            </Button>}
          </Box>
          <Box>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>Customer sharing</Typography>
            <Typography role="status" sx={{ fontSize: TYPE.body, fontWeight: 600, color: s.color }}>{s.label}</Typography>
            {writable && !r.shared_with_customer && <Typography id="report-share-hint" sx={{ fontSize: TYPE.label, color: neon.muted }}>
              Mark it after sending. Oddjob doesn’t send anything.
            </Typography>}
            {writable && blocked && !r.shared_with_customer && <Typography sx={{ fontSize: TYPE.label, color: neon.red }}>
              Fix the validation errors before recording a share or downloading.
            </Typography>}
            {writable && <Button size="small" variant={r.shared_with_customer ? 'text' : 'outlined'} sx={{ ...actionStyle, mt: 0.7 }}
              aria-describedby={r.shared_with_customer ? undefined : 'report-share-hint'}
              disabled={dirty || share.isPending || (blocked && !r.shared_with_customer)}
              onClick={() => share.mutate({ shared: !r.shared_with_customer, expected_revision: r.revision })}>
              {share.isPending ? 'Saving…' : r.shared_with_customer ? 'Undo share mark' : 'Mark as shared'}
            </Button>}
            {share.isError && <LoadError e={share.error} />}
          </Box>
        </Box>
      </Box>}

      {(saveError || uploadError || conflict || review.isError) && (
        <Box sx={{ px: 2 }}>
          {conflict && (
            <Alert severity="warning" variant="outlined" sx={{ fontSize: TYPE.cell, mb: 0.6 }}
              action={
                <Stack direction="row" spacing={0.6}>
                  <Button size="small" color="inherit" onClick={() => {
                    // Append over what landed: the conflicted draft becomes
                    // a new revision, so nobody's work is overwritten.
                    const theirs = conflict.current
                    setBaseRevision(theirs)
                    setConflict(null)
                    save.mutate(theirs)
                  }}>
                    Keep mine
                  </Button>
                  <Button size="small" color="inherit" onClick={() => {
                    setBaseRevision(null)
                     setDraft(null); setTitleDraft(null); setConflict(null)
                    setSeverityDraft(undefined); setTargetsDraft(null)
                    void qc.invalidateQueries({ queryKey: ['report', id] })
                  }}>Reload theirs</Button>
                </Stack>
              }>
              Somebody saved revision {conflict.current} while you were editing.
              Your text is still here — keep it as a new revision, or reload theirs.
            </Alert>
          )}
          {saveError && <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell, mb: 0.6 }}>{saveError}</Alert>}
          {uploadError && <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell, mb: 0.6 }}>{uploadError}</Alert>}
          {review.isError && <LoadError e={review.error} />}
        </Box>
      )}

      <input ref={fileInput} type="file" aria-label="Choose attachment" hidden
        onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f, 'attachment'); e.target.value = '' }} />
      <input ref={imageInput} type="file" accept="image/png,image/jpeg" hidden
        onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f, 'image'); e.target.value = '' }} />

      {/* ------------------------------------------------------- work surface */}
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.5, px: 2, pb: 1 }}>
        <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          {editing && (
            <Stack direction="row" useFlexGap spacing={0.8} sx={{ alignItems: 'center', flexWrap: 'wrap', py: 1 }}>
              <ToggleButtonGroup size="small" exclusive value={mode}
                onChange={(_, v: Mode | null) => v && setMode(v)}
                aria-label="How the document is shown">
                {MODES.map((m) => (
                  <ToggleButton key={m} value={m}
                    sx={{ px: 1.2, py: 0.15, fontSize: TYPE.label, textTransform: 'none',
                          color: neon.muted, borderColor: alpha(neon.purple, 0.35),
                          '&.Mui-selected': { color: neon.text,
                            bgcolor: alpha(neon.text, 0.08) } }}>
                    {m === 'write' ? 'Write' : m === 'split' ? 'Split' : 'Preview'}
                  </ToggleButton>
                ))}
              </ToggleButtonGroup>
              <Tooltip title="Paste an image into the text, or upload one (EXIF is stripped)">
                <span>
                  <Button size="small" startIcon={<ImageIcon />}
                    disabled={uploading} onClick={() => imageInput.current?.click()}
                    sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label }}>
                    Image
                  </Button>
                </span>
              </Tooltip>
            </Stack>
          )}

          <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.2 }}>
            {editing && mode !== 'preview' && (
              <Box sx={{ flex: 1, minWidth: 0, display: 'flex' }}>
                <TextField multiline fullWidth value={markdown}
                  inputRef={textRef}
                  onChange={(e) => {
                    setBaseRevision((base) => base ?? r.revision)
                    setDraft(e.target.value)
                  }}
                  onPaste={onPaste}
                  disabled={save.isPending}
                  placeholder="# Finding title&#10;&#10;## Impact and severity&#10;…"
                  slotProps={{ htmlInput: { 'aria-label': 'Report Markdown' }, input: { sx: {
                    fontFamily: 'inherit', fontSize: TYPE.cell,
                    lineHeight: 1.6, alignItems: 'flex-start', height: '100%',
                    overflow: 'auto',
                  } } }}
                  sx={{ flex: 1, minHeight: 0, '& .MuiInputBase-root': { height: '100%' } }} />
              </Box>
            )}
            {(!editing || mode !== 'write') && (
              <Box ref={previewRef} sx={{ flex: 1, minWidth: 0, overflow: 'auto',
                borderLeft: mode === 'split' ? `1px solid ${alpha(neon.muted, 0.25)}` : 0 }}>
                <Box component="article" sx={{ maxWidth: 820, mx: 'auto', px: 2,
                  pt: mode === 'split' ? 2 : 4, pb: 6 }}>
                  {markdown.trim()
                    ? <MarkdownView markdown={markdown} options={{ resolveImage }} />
                    : <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
                        Nothing written yet.
                      </Typography>}
                </Box>
              </Box>
            )}
          </Box>
        </Box>

        {panel && (
          <Box component="aside" aria-label={paneLabels[panel]} sx={{ width: panel === 'files' ? 360 : 300, maxWidth: { xs: '60%', md: '45%' }, display: 'flex', flexDirection: 'column',
            borderLeft: `1px solid ${alpha(neon.muted, 0.25)}`, pl: 1.5 }}>
            <Stack direction="row" sx={{ alignItems: 'center', py: 1 }}>
              <Typography sx={{ flex: 1, fontSize: TYPE.body, fontWeight: 600 }}>
                {paneLabels[panel]}
              </Typography>
              <IconButton size="small" aria-label="Close panel" onClick={() => setPanel(null)}>
                <CloseIcon sx={{ fontSize: ICON.control }} />
              </IconButton>
            </Stack>
            <Box sx={{ flex: 1, overflow: 'auto' }}>
              {panel === 'outline' && (
                <Stack>
                  {!headOutline.length && <Typography sx={{ fontSize: TYPE.label }}>No headings yet.</Typography>}
                  {headOutline.map((h, i) => (
                    <Button key={h.line} onClick={() => jumpTo(i)} sx={{ ...actionStyle,
                      justifyContent: 'flex-start', textAlign: 'left', pl: h.level, color: neon.text }}>
                      {h.text}
                    </Button>
                  ))}
                </Stack>
              )}
              {panel === 'validation' && (
                <Stack spacing={1}>
                  <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                    Checks for saved revision {r.revision}
                  </Typography>
                  {hasIssues && !lint.length
                    ? <Typography sx={{ fontSize: TYPE.label, color: l.color }}>{l.label} · Details unavailable.</Typography>
                    : <LintList findings={lint} />}
                  {lintNow.isError && <LoadError e={lintNow.error} />}
                  {writable && <Button size="small" onClick={() => lintNow.mutate()}
                    disabled={lintNow.isPending} sx={actionStyle}>
                    {lintNow.isPending ? 'Checking…' : 'Check again'}
                  </Button>}
                </Stack>
              )}
              {panel === 'files' && (
                 <AttachmentsPanel report={r} canWrite={writable && !!r.revision}
                  busy={uploading || detach.isPending} dirty={dirty}
                  onAttach={() => fileInput.current?.click()}
                  onDetach={(f) => { if (window.confirm(`Remove ${f.path.split('/').pop()} from the report? It stays in revision ${r.revision}.`)) {
                    setUploadError(null); detach.mutate(f.id)
                  } }} />
              )}
              {panel === 'history' && (
                <HistoryPanel report={r} canWrite={writable && !dirty}
                  onRestore={(rev) => restore.mutate(rev)} />
              )}
              {panel === 'activity' && <ActivityPanel report={r} />}
            </Box>
            {panel === 'files' && storage.data && !storage.data.encrypted && (
              <Typography sx={{ fontSize: TYPE.micro, color: neon.muted, pt: 0.5 }}>
                Attachments stored unencrypted (no blob key configured).
              </Typography>
            )}
          </Box>
        )}
      </Box>

      <Menu open={!!moreAt} onClose={() => setMoreAt(null)} anchorEl={moreAt}
        slotProps={{ paper: { sx: { backgroundColor: alpha(neon.paper, 0.99),
          backgroundImage: 'none', border: `1px solid ${alpha(neon.purple, 0.4)}` } } }}>
         {PANES.filter((p) => p !== 'files').map((p) => (
          <MenuItem key={p} selected={panel === p} sx={{ fontSize: TYPE.body }}
            onClick={() => { setPanel(p); setMoreAt(null) }}>
             {paneLabels[p]}
            {p === 'validation' && ` · ${l.label}`}
          </MenuItem>
        ))}
        <MenuItem disabled={blocked} sx={{ fontSize: TYPE.body }}
          onClick={() => { setMoreAt(null); setDownloading(true) }}>
          Download{dirty && ` revision ${r.revision}`}
        </MenuItem>
        <Box sx={{ px: 2, py: 1, borderTop: `1px solid ${alpha(neon.muted, 0.25)}`,
          fontSize: TYPE.label, color: neon.muted }}>
          {r.pack_name ?? 'No report type'}{r.pack_revision_id && ` · revision ID ${r.pack_revision_id}`}
          <br />{r.author && `${r.author} · `}{new Date(r.updated_at).toLocaleString()}
        </Box>
        {r.pack_revision_id && (
          <PackUpgrade project={project} packName={r.pack_name}
            current={r.pack_revision_id}
            disabled={!writable || dirty} onPick={(rev) => { setMoreAt(null); upgrade.mutate(rev) }}
            busy={upgrade.isPending} />
        )}
      </Menu>

      {downloading && <DownloadMenu report={r} onClose={() => setDownloading(false)} />}
    </Box>
  )
}

function LintList({ findings }: { findings: LintFinding[] }) {
  if (findings.length === 0) {
    return (
      <Typography sx={{ fontSize: TYPE.label, color: neon.green }}>No findings.</Typography>
    )
  }
  return (
    <Stack spacing={0.5}>
      {findings.map((f, i) => (
        <Box key={i}>
          <Typography sx={{ fontSize: TYPE.label, lineHeight: 1.35,
            color: f.severity === 'error' ? neon.red : neon.yellow }}>
            {f.line ? `line ${f.line} · ` : ''}{f.rule}
          </Typography>
          <Typography sx={{ fontSize: TYPE.label, lineHeight: 1.4, color: neon.muted }}>
            {f.message}
          </Typography>
          {f.excerpt && (
            <Typography sx={{ fontSize: TYPE.micro, lineHeight: 1.35,
              color: alpha(neon.muted, 0.85), whiteSpace: 'pre-wrap',
              wordBreak: 'break-word' }}>{f.excerpt}</Typography>
          )}
        </Box>
      ))}
    </Stack>
  )
}

/** Pick a newer revision of the report's type. Disabled while the draft is
 *  dirty: upgrading appends a revision, and appending over unsaved text is
 *  how it would be lost.
 *
 *  Only a revision of THIS report's report type is offered. The upgrade
 *  endpoint takes a pack revision id and refuses one from a type that
 *  does not govern this project, so a menu naming every type on the
 *  engagement offered choices it would reject.
 *
 *  The report carries the NAME of the type it pins (`pack_name`), and the
 *  listing carries each type's newest revision id. A type is offered when
 *  its newest revision is not the one held AND this report is pinned to
 *  that type, which the caller decides by name: a report behind its type
 *  pins an older revision id that no listing carries, so the id alone
 *  cannot say which type it belongs to. Where the name matches nothing
 *  (a type since archived, or renamed), no entry is offered rather than a
 *  guess at what the server will accept.
 *
 *  The pin is NEVER advanced here. A save keeps whatever revision the
 *  report holds (`save_report` copies it onto the new revision); moving
 *  the pin is this explicit action and nothing else. */
function PackUpgrade({ project, packName, current, disabled, onPick, busy }: {
  project: string; packName: string | null
  current: number; disabled: boolean
  onPick: (revisionId: number) => void; busy: boolean
}) {
  const packs = useQuery({ queryKey: ['report-packs', project],
                           queryFn: () => api.reportPacks(project) })
  const newer = (packs.data ?? []).filter((p) => packName != null
    && p.name === packName && p.latest_revision_id
    && p.latest_revision_id !== current)
  if (newer.length === 0) return null
  return (
    <>
      {newer.map((p) => (
        <MenuItem key={p.id} disabled={disabled || busy} sx={{ fontSize: TYPE.body }}
          onClick={() => onPick(p.latest_revision_id!)}>
          Move report type to revision {p.latest_revision}
        </MenuItem>
      ))}
    </>
  )
}
