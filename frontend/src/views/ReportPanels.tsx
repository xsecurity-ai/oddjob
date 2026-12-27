import { useMemo, useState } from 'react'
import {
  Box, Button, Divider, IconButton, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/CloseOutlined'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import DownloadIcon from '@mui/icons-material/DownloadOutlined'
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined'
import { useQuery } from '@tanstack/react-query'
import {
  api, type ReportDetail, type ReportEvent, type ReportFile, type ReportRevision,
} from '../lib/api'
import { build } from '../lib/route'
import { neon, themed } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { LoadError, Loading } from './reportsWidgets'

function RevisionOrigin({ revision, project }: { revision: ReportRevision; project: string }) {
  if (revision.source !== 'draft') return revision.change_note || revision.source
  let ids: number[] = []
  let hasNotes = false
  try {
    const data = JSON.parse(revision.change_note ?? '{}')
    if (Array.isArray(data?.finding_ids)) ids = data.finding_ids.filter(Number.isSafeInteger)
    hasNotes = typeof data?.notes_sha256 === 'string'
  } catch { /* Drafts without recognized provenance still have an origin label. */ }
  return <>AI draft{ids.length > 0 && <> · {ids.map((id, i) => (
    <span key={id}>{i > 0 && ', '}<Box component="a"
      href={build({ view: 'vulns', project, finding: id })}
      sx={{ color: neon.cyan }}>#{id}</Box></span>
  ))}</>}{hasNotes && ' · Pasted text'}</>
}

/** The right-hand panels of the report editor: attachments, history,
 *  activity. Kept apart from the editor so the editor file is the editor
 *  and this is the reading around it. */

export function AttachmentsPanel({ report, canWrite, busy, dirty, onAttach, onDetach }: {
  report: ReportDetail
  canWrite: boolean
  busy: boolean
  dirty: boolean
  onAttach: () => void
  onDetach: (f: ReportFile) => void
}) {
  const [preview, setPreview] = useState<{ file: ReportFile; url: string } | null>(null)
  const [error, setError] = useState<Error | null>(null)
  const count = report.files_detail.length
  const blocked = report.lint_errors > 0
  const writable = canWrite && !busy && !dirty

  return (
    <Box>
      <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 1 }}>
        Revision {report.revision} · {count} {count === 1 ? 'file' : 'files'}
      </Typography>
      <Stack direction="row" useFlexGap spacing={0.8} sx={{ flexWrap: 'wrap', mb: 1.2 }}>
        {canWrite && <Button size="small" variant="contained" disabled={!writable}
          sx={{ textTransform: 'none' }} onClick={onAttach}>Upload file</Button>}
        {count > 0 && <Button size="small" variant="outlined" disabled={blocked}
          sx={{ textTransform: 'none' }} href={api.reportAttachmentsZipUrl(report.id, report.revision)} download>
          Download all
        </Button>}
      </Stack>
      {canWrite && dirty && <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 1 }}>
        Save or discard your edits to add or remove files.
      </Typography>}
      {busy && <Typography role="status" sx={{ fontSize: TYPE.label, color: neon.muted }}>Updating attachments…</Typography>}
      {count > 0 && blocked && <Typography sx={{ fontSize: TYPE.label, color: neon.muted, mb: 1 }}>
        Fix validation errors to download the ZIP.
      </Typography>}
      {error && <LoadError e={error} />}
      {!count && <Box sx={{ border: `1px dashed ${alpha(neon.muted, 0.4)}`, borderRadius: 1, p: 1.5 }}>
        <Typography sx={head}>No attachments yet</Typography>
        {canWrite && <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
          Add a file to keep it with this report. Adding or removing a file creates a new revision.
        </Typography>}
      </Box>}
      <Stack spacing={0.4}>
        {report.files_detail.map((f) => (
          <AttachmentRow key={f.id} reportId={report.id} file={f}
            canWrite={writable} onDetach={() => onDetach(f)} onError={setError}
            onPreview={(url) => {
              if (preview) URL.revokeObjectURL(preview.url)
              setPreview({ file: f, url })
            }} />
        ))}
      </Stack>
      {preview && (
        <Box sx={{ mt: 1, p: 0.5, borderRadius: 1,
                   border: `1px solid ${alpha(neon.purple, 0.3)}` }}>
          <Stack direction="row" sx={{ alignItems: 'center', mb: 0.4 }}>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted, flex: 1,
              overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {preview.file.path}
            </Typography>
            {/* Closing a preview is not removing the attachment: this was
                a trash can, beside the row that really does remove it. */}
            <Tooltip title="Close the preview">
              <IconButton size="small" onClick={() => {
                URL.revokeObjectURL(preview.url); setPreview(null)
              }} aria-label="Close the preview">
                <CloseIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
              </IconButton>
            </Tooltip>
          </Stack>
          <Box component="img" src={preview.url} alt={preview.file.path}
            sx={{ maxWidth: '100%', display: 'block', borderRadius: 0.5 }} />
        </Box>
      )}
    </Box>
  )
}

function AttachmentRow({ reportId, file, canWrite, onDetach, onPreview, onError }: {
  reportId: number; file: ReportFile; canWrite: boolean
  onDetach: () => void; onPreview: (url: string) => void
  onError: (error: Error | null) => void
}) {
  const isImage = file.mime === 'image/png' || file.mime === 'image/jpeg'
  const filename = file.path.split('/').pop() ?? 'file'
  const size = file.size < 1024 ? `${file.size} B` : file.size < 1024 * 1024
    ? `${(file.size / 1024).toFixed(1)} KB` : `${(file.size / 1024 / 1024).toFixed(1)} MB`
  const load = async (preview: boolean) => {
    onError(null)
    try {
      const blob = await api.reportFileBlob(reportId, file.id)
      const url = URL.createObjectURL(blob)
      if (preview && isImage) { onPreview(url); return }
      const a = document.createElement('a')
      a.href = url; a.download = filename
      document.body.appendChild(a); a.click(); a.remove()
      setTimeout(() => URL.revokeObjectURL(url), 10_000)
    } catch (e) {
      onError(e instanceof Error ? e : new Error('Could not load attachment'))
    }
  }
  return (
    <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center', px: 0.8, py: 0.6,
      borderBottom: `1px solid ${alpha(neon.muted, 0.22)}` }}>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography noWrap title={file.path} sx={{ fontSize: TYPE.body, color: neon.text }}>{filename}</Typography>
        <Typography sx={{ fontSize: TYPE.micro, color: neon.muted }}>{size}</Typography>
      </Box>
      {/* Preview looks at it, Download saves it: two controls that looked
          identical until one of them did nothing you could see. */}
      {isImage && (
        <Tooltip title="Preview">
          <IconButton size="small" onClick={() => void load(true)} aria-label={`Preview ${filename}`}>
            <VisibilityIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
          </IconButton>
        </Tooltip>
      )}
      <Tooltip title="Download">
        <IconButton size="small" onClick={() => void load(false)} aria-label={`Download ${filename}`}>
          <DownloadIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
        </IconButton>
      </Tooltip>
      {canWrite && (
        <Tooltip title="Remove in a new revision">
          <IconButton size="small" onClick={onDetach} aria-label={`Remove ${filename}`}>
            <DeleteIcon sx={{ fontSize: ICON.inline, color: neon.muted }} />
          </IconButton>
        </Tooltip>
      )}
    </Stack>
  )
}

/** Revision history, with a diff against the one before it and a restore. */
export function HistoryPanel({ report, canWrite, onRestore }: {
  report: ReportDetail; canWrite: boolean; onRestore: (revision: number) => void
}) {
  const revs = useQuery({
    queryKey: ['report-revisions', report.id],
    queryFn: () => api.reportRevisions(report.id),
  })
  const [compare, setCompare] = useState<{ from: number; to: number } | null>(null)
  const fromSnap = useQuery({
    queryKey: ['report-snapshot', report.id, compare?.from],
    queryFn: () => api.reportSnapshot(report.id, compare!.from),
    enabled: !!compare,
  })
  const toSnap = useQuery({
    queryKey: ['report-snapshot', report.id, compare?.to],
    queryFn: () => api.reportSnapshot(report.id, compare!.to),
    enabled: !!compare,
  })
  return (
    <Box>
      {revs.isLoading && <Loading />}
      {revs.isError && <LoadError e={revs.error} />}
      {revs.isSuccess && (revs.data ?? []).length === 0 && (
        <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
          This report has no revisions yet.
        </Typography>
      )}
      <Stack divider={<Divider sx={{ borderColor: alpha(neon.purple, 0.14) }} />}>
        {(revs.data ?? []).map((r: ReportRevision, i: number, all: ReportRevision[]) => {
          const prev = all[i + 1]
          const current = r.revision === report.revision
          return (
            <Box key={r.id} sx={{ py: 0.6 }}>
              <Stack direction="row" spacing={0.8} sx={{ alignItems: 'baseline' }}>
                <Typography sx={{ fontSize: TYPE.label, color: current ? neon.text : neon.muted,
                  fontWeight: current ? 700 : 400, minWidth: 28 }}>
                  r{r.revision}
                </Typography>
                <Typography sx={{ fontSize: TYPE.body, color: neon.text, flex: 1,
                  overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                  title={r.change_note || r.source}>
                  <RevisionOrigin revision={r} project={report.project_code} />
                </Typography>
                {current && (
                  <Typography sx={{ fontSize: TYPE.micro, color: neon.muted }}>
                    current
                  </Typography>
                )}
              </Stack>
              <Stack direction="row" spacing={1.2} sx={{ alignItems: 'baseline', pl: 4 }}>
                <Typography sx={{ fontSize: TYPE.label, color: neon.muted, flex: 1 }}>
                  {r.author ?? 'someone'} · {new Date(r.created_at).toLocaleString()}
                </Typography>
                {prev && (
                  <Typography component="button" type="button"
                    onClick={() => setCompare({ from: prev.revision, to: r.revision })}
                    sx={{ border: 0, background: 'none', p: 0, cursor: 'pointer',
                          font: 'inherit', fontSize: TYPE.label, color: neon.muted,
                          '&:hover': { color: neon.text } }}>
                    Compare with r{prev.revision}
                  </Typography>
                )}
                {!current && canWrite && (
                  <Typography component="button" type="button"
                    onClick={() => {
                      if (window.confirm(`Restore r${r.revision} as a new revision on top?`)) {
                        onRestore(r.revision)
                      }
                    }}
                    sx={{ border: 0, background: 'none', p: 0, cursor: 'pointer',
                          font: 'inherit', fontSize: TYPE.label, color: neon.muted,
                          '&:hover': { color: neon.text } }}>
                    Restore as a new revision
                  </Typography>
                )}
              </Stack>
            </Box>
          )
        })}
      </Stack>
      {fromSnap.data && toSnap.data && (
        <DiffBox
          label={`r${compare!.from} → r${compare!.to}`}
          before={fromSnap.data.markdown}
          after={toSnap.data.markdown}
          onClose={() => setCompare(null)} />
      )}
    </Box>
  )
}

/** A line diff. LCS over lines, which is right for a document and fast
 *  enough at a few thousand lines; anything longer is said to be too long
 *  rather than freezing the tab. */
export function diffLines(a: string, b: string) {
  // `''.split('\n')` is `['']` -- one empty line. That is right for a
  // document whose first line is blank and WRONG for an absent one:
  // diffing the first revision against nothing would report a deleted
  // empty line that never existed.
  const A = a === '' ? [] : a.split('\n')
  const B = b === '' ? [] : b.split('\n')
  const n = A.length; const m = B.length
  if (n * m > 4_000_000) return null
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0))
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
    }
  }
  const out: { kind: 'same' | 'add' | 'del'; text: string }[] = []
  let i = 0; let j = 0
  while (i < n && j < m) {
    if (A[i] === B[j]) { out.push({ kind: 'same', text: A[i] }); i++; j++ }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push({ kind: 'del', text: A[i] }); i++ }
    else { out.push({ kind: 'add', text: B[j] }); j++ }
  }
  while (i < n) { out.push({ kind: 'del', text: A[i] }); i++ }
  while (j < m) { out.push({ kind: 'add', text: B[j] }); j++ }
  return out
}

function DiffBox({ label, before, after, onClose }: {
  label: string; before: string; after: string; onClose: () => void
}) {
  const lines = useMemo(() => diffLines(before, after), [before, after])
  return (
    <Box sx={{ mt: 1.2, borderRadius: 1, border: `1px solid ${alpha(neon.purple, 0.3)}`,
               overflow: 'hidden' }}>
      <Stack direction="row" sx={{ alignItems: 'center', px: 1, py: 0.4,
        borderBottom: `1px solid ${alpha(neon.purple, 0.2)}` }}>
        <Typography sx={{ fontSize: TYPE.label, color: neon.text, flex: 1 }}>
          {label}
        </Typography>
        <Typography component="button" type="button" onClick={onClose}
          sx={{ border: 0, background: 'none', p: 0, cursor: 'pointer',
                font: 'inherit', fontSize: TYPE.label, color: neon.muted,
                '&:hover': { color: neon.text } }}>
          Close
        </Typography>
      </Stack>
      {lines === null ? (
        <Typography sx={{ fontSize: TYPE.body, p: 1, color: neon.muted }}>
          This pair of revisions is too large to diff here; download both and
          compare them in a diff tool.
        </Typography>
      ) : (
        <Box sx={{ maxHeight: 300, overflow: 'auto', fontFamily: 'inherit',
                   fontSize: TYPE.label, lineHeight: 1.5 }}>
          {lines.map((l, idx) => (
            <Box key={idx} sx={{
              px: 1, whiteSpace: 'pre-wrap', wordBreak: 'break-word',
              bgcolor: l.kind === 'add' ? alpha(neon.green, 0.14)
                : l.kind === 'del' ? alpha(neon.red, 0.14) : 'transparent',
              color: l.kind === 'same' ? neon.muted : neon.text,
            }}>
              {l.kind === 'add' ? '+ ' : l.kind === 'del' ? '- ' : '  '}{l.text || ' '}
            </Box>
          ))}
        </Box>
      )}
    </Box>
  )
}

/** Who has this, and what has happened to it. */
export function ActivityPanel({ report }: { report: ReportDetail }) {
  const ev = useQuery({
    queryKey: ['report-events', report.id],
    queryFn: () => api.reportEvents(report.id),
  })
  return (
    <Box>
      {ev.isLoading && <Loading />}
      {ev.isError && <LoadError e={ev.error} />}
      {ev.isSuccess && (ev.data ?? []).length === 0 && (
        <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
          Nothing has happened to this report yet.
        </Typography>
      )}
      <Stack divider={<Divider sx={{ borderColor: alpha(neon.purple, 0.14) }} />}>
        {(ev.data ?? []).map((e: ReportEvent) => (
          <Stack key={e.id} direction="row" spacing={0.8}
            sx={{ alignItems: 'baseline', py: 0.4 }}>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted, minWidth: 54 }}>
              {e.kind}
            </Typography>
            <Typography sx={{ fontSize: TYPE.body, color: neon.text, flex: 1 }}>
              {e.actor ?? 'someone'}
              {e.recipient ? ` → ${e.recipient}` : ''}
              {e.revision ? ` · r${e.revision}` : ''}
            </Typography>
            <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
              {new Date(e.at).toLocaleDateString()}
            </Typography>
          </Stack>
        ))}
      </Stack>
    </Box>
  )
}

// The section labels of this pane. A plain bold caption: these are rail
// headings, and an Orbitron micro-caps banner over a list of revisions
// is ceremony where a document expects a label.
const head = themed(() => ({
  fontSize: TYPE.label, fontWeight: 700, color: neon.text,
} as const))
