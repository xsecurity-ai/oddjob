import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, IconButton, Menu, MenuItem, Stack, TextField,
  ToggleButton, ToggleButtonGroup, Tooltip, Typography, alpha,
} from '@mui/material'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import SaveIcon from '@mui/icons-material/SaveOutlined'
import DownloadIcon from '@mui/icons-material/DownloadOutlined'
import ShareIcon from '@mui/icons-material/IosShareOutlined'
import AttachIcon from '@mui/icons-material/AttachFileOutlined'
import ImageIcon from '@mui/icons-material/ImageOutlined'
import MoreIcon from '@mui/icons-material/MoreVert'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ExpandLessIcon from '@mui/icons-material/ExpandLess'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, type LintFinding } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useLive } from '../lib/useLive'
import { MarkdownView, outline, sectionEnds } from '../components/reportMarkdown'
import { neon } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { SHARE, lintLabel } from './ReportsView'
import { DownloadMenu, LoadError, Loading, ShareDialog } from './reportsWidgets'
import { ActivityPanel, AttachmentsPanel, HistoryPanel } from './ReportPanels'

/**
 * One report, open for work.
 *
 * One toolbar: Back, the title (editable), the revision, Save, and the
 * actions that change what leaves the building — Download and Record
 * share. The Write / Split / Preview switch, the attachment buttons and
 * the lint are one line beneath it.
 *
 * The lint is visible in EVERY mode, not only beside the editor. It used
 * to live in the right rail of the Write view, so previewing the thing a
 * customer will read hid the count that decides whether it can leave. The
 * count expands into the findings inline, so a number that needs
 * attention is one click from what needs fixing.
 *
 * The outline and the Files/History/Activity pane both collapse. A narrow
 * screen and a wide one have different amounts of room for them, and the
 * text being written is what deserves whatever there is.
 *
 * The save is optimistic-concurrency: the markdown goes with the revision it
 * was loaded at, and a mismatch is a 409. On a 409 the editor KEEPS the
 * user's text on screen — throwing away ten minutes of typing because
 * somebody else saved is the failure this feature exists to avoid — and
 * offers Reload (theirs) or Restore (mine, as a new revision on top).
 */

const MODES = ['write', 'split', 'preview'] as const
type Mode = (typeof MODES)[number]
const PANES = ['files', 'history', 'activity'] as const
type Pane = (typeof PANES)[number]

export function ReportEditor({ id, project, initialPane, onClose }: {
  id: number
  project: string
  /** The pane the row menu asked for ("history"). Validated against this
   *  editor's own panes, so a stale or hand-typed `?pane=` lands on Files
   *  rather than on nothing. */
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
  const [note, setNote] = useState('')
  const [mode, setMode] = useState<Mode>('split')
  const [panel, setPanel] = useState<Pane>(
    (PANES as readonly string[]).includes(initialPane ?? '') ? initialPane as Pane : 'files')
  const [panelOpen, setPanelOpen] = useState(true)
  const [outlineOpen, setOutlineOpen] = useState(true)
  const [lintOpen, setLintOpen] = useState(false)
  const [conflict, setConflict] = useState<{ current: number; base: number } | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [sharing, setSharing] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [moreAt, setMoreAt] = useState<HTMLElement | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const imageInput = useRef<HTMLInputElement>(null)
  const fileKind = useRef<'evidence' | 'companion'>('evidence')
  const [attachAt, setAttachAt] = useState<HTMLElement | null>(null)
  const [baseRevision, setBaseRevision] = useState<number | null>(null)
  const textRef = useRef<HTMLTextAreaElement>(null)

  const r = detail.data
  const markdown = draft ?? r?.markdown ?? ''
  const title = titleDraft ?? r?.title ?? ''
  const dirty = draft !== null || titleDraft !== null

  // A different report open in the same pane starts clean.
  useEffect(() => {
    setDraft(null); setTitleDraft(null); setNote(''); setConflict(null)
    setSaveError(null); setUploadError(null)
    setBaseRevision(null)
  }, [id])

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
      })
    },
    onSuccess: (next) => {
      setBaseRevision(null)
      setDraft(null); setTitleDraft(null); setNote(''); setConflict(null)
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
      qc.setQueryData(['report', id], next)
      void qc.invalidateQueries({ queryKey: ['report-revisions', id] })
      void qc.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (e) => setSaveError(e instanceof Error ? e.message : String(e)),
  })

  const detach = useMutation({
    mutationFn: (fileId: number) => api.detachReportFile(id, fileId, r!.revision),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['report', id] }),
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

  const upload = async (file: File, kind: 'image' | 'evidence' | 'companion') => {
    if (!r) return
    setUploadError(null)
    try {
      const attachment = await api.attachReportFile(id, file, kind, r.revision)
      await qc.invalidateQueries({ queryKey: ['report', id] })
      return attachment
    } catch (e) {
      setUploadError(e instanceof Error ? e.message : String(e))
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
      setBaseRevision((base) => base ?? r.revision)
      setDraft((cur) => `${cur ?? r.markdown}\n\n![](${attachment.path})\n`)
    })
  }

  // Ctrl/Cmd-S saves; without it every keyboard habit lands on the browser.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault()
        if (writable && dirty && r && !conflict) save.mutate()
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
    if (!el || !head) return
    const lines = markdown.split('\n')
    const end = Math.max(head.line, sectionEnds(headOutline, lines.length)[index])
    const start = lines.slice(0, head.line - 1).join('\n').length + (head.line > 1 ? 1 : 0)
    const stop = lines.slice(0, end).join('\n').length
    setMode((m) => (m === 'preview' ? 'split' : m))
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

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      {/* ---------------------------------------------------------- toolbar */}
      <Box sx={{ px: 2, pt: 1, pb: 0.5 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          <Tooltip title="Back to reports">
            <IconButton size="small" onClick={onClose} aria-label="Back to reports"
              sx={{ color: neon.muted, '&:hover': { color: neon.text } }}>
              <ArrowBackIcon sx={{ fontSize: ICON.control }} />
            </IconButton>
          </Tooltip>
          <TextField variant="standard" value={title}
            onChange={(e) => {
              setBaseRevision((base) => base ?? r.revision)
              setTitleDraft(e.target.value)
            }}
            disabled={!writable}
            placeholder="Untitled report"
            slotProps={{ input: { disableUnderline: !writable, sx: {
              fontSize: TYPE.title, fontWeight: 600, color: neon.text } } }}
            sx={{ flex: 1, maxWidth: 640 }} />
          <Typography sx={{ fontSize: TYPE.label, color: neon.muted, whiteSpace: 'nowrap' }}>
            revision {r.revision || '—'}
          </Typography>
          <Box sx={{ flex: 1 }} />
          <Tooltip title={blocked
            ? `${l.label}: download and share are blocked until they are fixed`
            : 'Download a zip, or an encrypted one'}>
            <span>
              <Button size="small" startIcon={<DownloadIcon />}
                disabled={blocked}
                onClick={() => setDownloading(true)}
                sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui }}>
                Download
              </Button>
            </span>
          </Tooltip>
          <Tooltip title={blocked
            ? `${l.label}: a report with errors is not recorded as shared`
            : !writable ? 'Read-only here: you can read and download, not share'
                        : 'Record that this revision went to somebody'}>
            <span>
              <Button size="small" startIcon={<ShareIcon />}
                disabled={!writable || blocked}
                onClick={() => setSharing(true)}
                sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui }}>
                Record share
              </Button>
            </span>
          </Tooltip>
          <Tooltip title="Save (Ctrl/Cmd-S)">
            <span>
              <Button size="small" variant="outlined"
                disabled={!writable || !dirty || save.isPending || !!conflict}
                startIcon={<SaveIcon />} onClick={() => save.mutate()}
                sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5),
                      textTransform: 'none', fontSize: TYPE.ui }}>
                {save.isPending ? 'Saving…' : dirty ? 'Save' : 'Saved'}
              </Button>
            </span>
          </Tooltip>
          {/* The report TYPE the document is judged against, and the one
              deliberate act that moves its pin. Both are rare, so both
              are behind this one control rather than beside Save. */}
          <Tooltip title={r.pack_name
            ? `Report type: ${r.pack_name}${r.pack_revision_id ? ` (revision id ${r.pack_revision_id})` : ''}`
            : 'This report has no report type'}>
            <IconButton size="small" onClick={(e) => setMoreAt(e.currentTarget)}
              aria-label="Report type and settings" sx={{ color: neon.muted }}>
              <MoreIcon sx={{ fontSize: ICON.control }} />
            </IconButton>
          </Tooltip>
        </Stack>

        {/* The facts about the report, and the state that decides whether
            it can leave: sharing, then lint — in every mode. */}
        <Stack direction="row" spacing={1.6} sx={{ alignItems: 'center',
          mt: 0.2, pl: 4.4, flexWrap: 'wrap', rowGap: 0.4 }}>
          <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
            {r.pack_name ?? 'no report type'}
            {r.author ? ` · ${r.author}` : ''} · modified{' '}
            {new Date(r.updated_at).toLocaleString()}
          </Typography>
          <Typography sx={{ fontSize: TYPE.label, color: s.color }}>
            {s.label}
          </Typography>
          <Box
            component="button" type="button"
            onClick={() => setLintOpen(!lintOpen)}
            aria-expanded={lintOpen}
            title={lintOpen ? 'Hide the findings' : 'Show every finding'}
            sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.4,
                  border: 0, background: 'none', p: 0, cursor: 'pointer',
                  font: 'inherit', color: l.color, fontSize: TYPE.label }}>
            {l.label}
            {lintOpen ? <ExpandLessIcon sx={{ fontSize: ICON.inline }} />
                      : <ExpandMoreIcon sx={{ fontSize: ICON.inline }} />}
          </Box>
          {!writable && (
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
              read-only — you can read and download but not edit
            </Typography>
          )}
        </Stack>

        {lintOpen && (
          <Box sx={{ mt: 0.6, pl: 4.4, maxHeight: 180, overflow: 'auto' }}>
            <LintList findings={lint} clean="No findings. Share and download are open." />
            <Button size="small" onClick={() => lintNow.mutate()}
              disabled={lintNow.isPending}
              sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label,
                    minWidth: 0, mt: 0.3 }}>
              {lintNow.isPending ? 'checking…' : 'Check again'}
            </Button>
          </Box>
        )}
      </Box>

      {(saveError || uploadError || conflict) && (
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
        </Box>
      )}

      <input ref={fileInput} type="file" hidden
        onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f, fileKind.current); e.target.value = '' }} />
      <input ref={imageInput} type="file" accept="image/png,image/jpeg" hidden
        onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f, 'image'); e.target.value = '' }} />

      {/* ------------------------------------------------------- work surface */}
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.5, px: 2, pb: 1 }}>
        <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          {/* The mode switch, the attachments, the outline and the pane.
              One line: everything here is about how the document is
              shown, not about the document. */}
          <Stack direction="row" spacing={0.8} sx={{ alignItems: 'center', mb: 0.6 }}>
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
            {writable && (
              <Tooltip title="Paste an image into the text, or upload one (EXIF is stripped)">
                <span>
                  <Button size="small" startIcon={<ImageIcon />}
                    onClick={() => imageInput.current?.click()}
                    sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label }}>
                    Image
                  </Button>
                </span>
              </Tooltip>
            )}
            {writable && (
              <Tooltip title="Attach evidence or a companion file">
                <span>
                  <Button size="small" startIcon={<AttachIcon />}
                    onClick={(e) => setAttachAt(e.currentTarget)}
                    sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.label }}>
                    Attach
                  </Button>
                </span>
              </Tooltip>
            )}
            <Menu anchorEl={attachAt} open={!!attachAt} onClose={() => setAttachAt(null)}>
              {(['evidence', 'companion'] as const).map((kind) => (
                <MenuItem key={kind} onClick={() => {
                  fileKind.current = kind
                  setAttachAt(null)
                  fileInput.current?.click()
                }}>
                  {kind === 'evidence' ? 'Evidence' : 'Companion file'}
                </MenuItem>
              ))}
            </Menu>
            <Box sx={{ flex: 1 }} />
            <Tooltip title={outlineOpen ? 'Hide the outline' : 'Show the outline'}>
              <Button size="small" onClick={() => setOutlineOpen(!outlineOpen)}
                sx={{ color: outlineOpen ? neon.text : neon.muted,
                      textTransform: 'none', fontSize: TYPE.label, minWidth: 0 }}>
                Outline
              </Button>
            </Tooltip>
            <Tooltip title={panelOpen
              ? 'Hide files, history and activity'
              : 'Show files, history and activity'}>
              <Button size="small" onClick={() => setPanelOpen(!panelOpen)}
                sx={{ color: panelOpen ? neon.text : neon.muted,
                      textTransform: 'none', fontSize: TYPE.label, minWidth: 0 }}>
                Files · History · Activity
                {panelOpen ? <ExpandLessIcon sx={{ fontSize: ICON.inline, ml: 0.2 }} />
                           : <ExpandMoreIcon sx={{ fontSize: ICON.inline, ml: 0.2 }} />}
              </Button>
            </Tooltip>
          </Stack>

          <Box sx={{ flex: 1, minHeight: 0, display: 'flex', gap: 1.2 }}>
            {mode !== 'preview' && (
              <Box sx={{ flex: 1.15, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
                <Box sx={{ display: 'flex', gap: 1.2, flex: 1, minHeight: 0 }}>
                  <TextField multiline fullWidth value={markdown}
                    inputRef={textRef}
                    onChange={(e) => {
                      setBaseRevision((base) => base ?? r.revision)
                      setDraft(e.target.value)
                    }}
                    onPaste={onPaste}
                    disabled={!writable}
                    placeholder="# Finding title&#10;&#10;## Impact and severity&#10;…"
                    slotProps={{ input: { sx: {
                      fontFamily: 'inherit', fontSize: TYPE.cell,
                      lineHeight: 1.6, alignItems: 'flex-start', height: '100%',
                      overflow: 'auto',
                    } } }}
                    sx={{ flex: 1, minHeight: 0, '& .MuiInputBase-root': { height: '100%' } }} />
                  {outlineOpen && (
                    <Box sx={{ width: 196, minWidth: 150, overflow: 'auto',
                               borderLeft: `1px solid ${alpha(neon.purple, 0.25)}`, pl: 1 }}>
                      <Typography sx={railHead}>Outline</Typography>
                      {headOutline.length === 0 && (
                        <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                          No headings yet.
                        </Typography>
                      )}
                      {headOutline.map((h, i) => (
                        <Typography key={i}
                          onClick={() => jumpTo(i)}
                          title={`Line ${h.line} — click to select the section`}
                          sx={{
                            fontSize: TYPE.label, pl: (h.level - 1) * 0.9,
                            color: neon.text, cursor: 'pointer',
                            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                            '&:hover': { textDecoration: 'underline' },
                          }}>{h.text}</Typography>
                      ))}
                    </Box>
                  )}
                </Box>
              </Box>
            )}
            {mode !== 'write' && (
              <Box sx={{ flex: 1, minWidth: 0, overflow: 'auto', pr: 0.5,
                         borderLeft: mode === 'split' ? `1px solid ${alpha(neon.purple, 0.25)}` : 0,
                         pl: mode === 'split' ? 1.4 : 0 }}>
                {markdown.trim()
                  ? <MarkdownView markdown={markdown} options={{ resolveImage }} />
                  : <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
                      Nothing written yet.
                    </Typography>}
              </Box>
            )}
          </Box>
        </Box>

        {/* The pane collapses to a rail rather than disappearing: the
            counts stay readable, which is the reason to look at it. */}
        {panelOpen ? (
          <Box sx={{ width: 300, minWidth: 240, display: 'flex', flexDirection: 'column',
                     borderLeft: `1px solid ${alpha(neon.purple, 0.25)}`, pl: 1.2 }}>
            <Stack direction="row" spacing={0.2} sx={{ alignItems: 'center', mb: 0.4 }}>
              {PANES.map((p) => (
                <Box key={p} component="button" type="button"
                  onClick={() => setPanel(p)}
                  sx={{ border: 0, background: 'none', cursor: 'pointer',
                        font: 'inherit', px: 0.6, py: 0.2, fontSize: TYPE.label,
                        color: panel === p ? neon.text : neon.muted,
                        borderBottom: `1px solid ${panel === p ? neon.text : 'transparent'}` }}>
                  {p === 'files' ? `Files (${r.files_detail.length})`
                    : p === 'history' ? 'History' : 'Activity'}
                </Box>
              ))}
            </Stack>
            <Box sx={{ flex: 1, overflow: 'auto' }}>
              {panel === 'files' && (
                <AttachmentsPanel report={r} canWrite={writable}
                  onAttach={() => fileInput.current?.click()}
                  onDetach={(f) => { if (window.confirm(`Remove ${f.path}?`)) detach.mutate(f.id) }} />
              )}
              {panel === 'history' && (
                <HistoryPanel report={r} canWrite={writable}
                  onRestore={(rev) => restore.mutate(rev)} />
              )}
              {panel === 'activity' && <ActivityPanel report={r} />}
            </Box>
            {storage.data && !storage.data.encrypted && (
              <Typography sx={{ fontSize: TYPE.micro, color: neon.muted, pt: 0.5 }}>
                Attachments stored unencrypted (no blob key configured).
              </Typography>
            )}
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center',
                     gap: 0.4, borderLeft: `1px solid ${alpha(neon.purple, 0.25)}`,
                     pl: 0.6 }}>
            <Tooltip title="Show files, history and activity" placement="left">
              <IconButton size="small" onClick={() => setPanelOpen(true)}
                aria-label="Show the side pane">
                <ExpandMoreIcon sx={{ fontSize: ICON.control, color: neon.muted }} />
              </IconButton>
            </Tooltip>
            <Typography sx={{ fontSize: TYPE.micro, color: neon.muted, writingMode: 'vertical-rl' }}>
              Files {r.files_detail.length}
            </Typography>
          </Box>
        )}
      </Box>

      <Menu open={!!moreAt} onClose={() => setMoreAt(null)} anchorEl={moreAt}
        slotProps={{ paper: { sx: { backgroundColor: alpha(neon.paper, 0.99),
          backgroundImage: 'none', border: `1px solid ${alpha(neon.purple, 0.4)}` } } }}>
        {r.pack_revision_id && (
          <PackUpgrade project={project} packName={r.pack_name}
            current={r.pack_revision_id}
            disabled={!writable || dirty} onPick={(rev) => upgrade.mutate(rev)}
            busy={upgrade.isPending} />
        )}
        <MenuItem disabled sx={{ fontSize: TYPE.body }}>
          revision {r.revision}
          {r.pack_name ? ` · ${r.pack_name}` : ''}
        </MenuItem>
      </Menu>

      {sharing && (
        <ShareDialog report={r} onClose={() => setSharing(false)}
          onDone={() => {
            setSharing(false)
            void qc.invalidateQueries({ queryKey: ['report', id] })
            void qc.invalidateQueries({ queryKey: ['reports'] })
            void qc.invalidateQueries({ queryKey: ['report-events', id] })
          }} />
      )}
      {downloading && <DownloadMenu report={r} onClose={() => setDownloading(false)} />}
    </Box>
  )
}

/** The section labels down each side pane. Ordinary caps at the body's
 *  own size: a rail is a list, not a banner. */
const railHead = {
  fontSize: TYPE.label, fontWeight: 700, color: neon.text, mb: 0.4,
} as const

/** Every lint finding, or one sentence when there are none.
 *
 *  The list is NOT truncated. It used to stop at eight, which meant a
 *  report with nine problems said there were nine and showed eight —
 *  and the ninth is the one nobody fixes.
 *
 *  "No findings" and "could not check" are different sentences, and the
 *  caller passes which: an empty list from a successful check is clean,
 *  an empty list from a failed one is not. */
function LintList({ findings, clean }: { findings: LintFinding[]; clean: string }) {
  if (findings.length === 0) {
    return (
      <Typography sx={{ fontSize: TYPE.label, color: neon.green }}>{clean}</Typography>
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
          Move to revision {p.latest_revision}
        </MenuItem>
      ))}
    </>
  )
}
