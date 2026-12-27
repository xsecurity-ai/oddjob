import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Alert, Autocomplete, Box, Button, Checkbox, Chip, CircularProgress, Dialog, DialogActions,
  DialogContent, DialogTitle, Divider, FormControlLabel, LinearProgress, Menu, MenuItem, Stack,
  TextField, Typography, alpha,
} from '@mui/material'
import LockIcon from '@mui/icons-material/LockOutlined'
import ArchiveIcon from '@mui/icons-material/ArchiveOutlined'
import DownloadIcon from '@mui/icons-material/DownloadOutlined'
import HistoryIcon from '@mui/icons-material/HistoryOutlined'
import OpenIcon from '@mui/icons-material/OpenInNewOutlined'
import UnarchiveIcon from '@mui/icons-material/UnarchiveOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ExpandLessIcon from '@mui/icons-material/ExpandLess'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, ApiError, type BulkGroup, type BulkJob, type BulkPreview, type Report, type ReportEvent,
  type ReportTarget, type Vuln,
} from '../lib/api'
import { fate, sayTrashed, useRetention } from '../lib/trash'
import { neon, themed } from '../theme'
import { iconSx, TYPE } from './reportStyles'
import { SHARE } from './ReportsView'

/**
 * The Reports view's parts: the row menu, the inline "new report" strip,
 * the share and download dialogs, the report type clone/import dialogs,
 * and the Archive tab.
 *
 * Kept out of the views so a view stays a table with tabs rather than a
 * form with a table in it.
 */

/** Paper for the dialogs that remain. A dialog is a document surface:
 *  the theme's own paper colour, no border colour of its own. The neon
 *  frames that used to be here made every dialog look like a warning. */
const dialogPaper = themed(() => ({
  backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
  border: `1px solid ${alpha(neon.purple, 0.35)}`,
} as const))

/** A dialog's title: the same face and weight as every other heading,
 *  no halo, no tracking. */
const titleSx = themed(() => ({
  fontSize: TYPE.title, fontWeight: 700, color: neon.text,
  borderBottom: `1px solid ${alpha(neon.purple, 0.28)}`, pb: 1.2,
} as const))

/** The report a row's menu acts on, and where it was opened. */
export interface RowTarget { report: Report; x: number; y: number }

/** The secondary actions on one report, all of them in one place.
 *
 *  The row used to carry four icon buttons and two more columns: Open and
 *  History were the same action, Preview and Download shared one glyph,
 *  and a preview was closed with a trash can. Now the title opens the
 *  report and everything else is here, spelled out:
 *
 *    Open            the editor — the same thing the title does
 *    History         what used to be a second icon for Open with no way
 *                    to say "history": it carries a query the editor
 *                    reads to open on the History pane
 *
 *  Share and archive are the two actions the server guards; they are
 *  disabled with the reason on the item rather than hidden, because a
 *  menu that quietly lacks an entry says nothing about why. */
export function ReportRowMenu({ target, tab, isAdmin,
  onClose, onOpen, onHistory, onDownload, onArchived, onMove, canMoveUp, canMoveDown }: {
  target: RowTarget | null
  tab: 'reports' | 'archive'
  isAdmin: boolean
  onClose: () => void
  onOpen: (r: Report) => void
  onHistory: (r: Report) => void
  onDownload: (r: Report) => void
  onArchived: () => void
  onMove?: (delta: -1 | 1) => void
  canMoveUp: boolean
  canMoveDown: boolean
}) {
  const r = target?.report ?? null
  const qc = useQueryClient()
  const archive = useMutation({
    mutationFn: (id: number) => api.archiveReport(id),
    onSuccess: () => { onClose(); qc.invalidateQueries({ queryKey: ['reports'] }); onArchived() },
  })
  const unarchive = useMutation({
    mutationFn: (id: number) => api.unarchiveReport(id),
    onSuccess: () => { onClose(); qc.invalidateQueries({ queryKey: ['reports'] }); onArchived() },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteReport(id),
    onSuccess: (d) => { sayTrashed('Report', r?.project_code ?? null, d.trash_ids); onClose(); qc.invalidateQueries({ queryKey: ['reports'] }); onArchived() },
    onError: (e: Error) => window.alert(e.message),
  })
  const retention = useRetention(r?.project_code, tab === 'archive')
  const item = { fontSize: TYPE.cell, minWidth: 210 }
  return (
    <Menu open={!!target} onClose={onClose}
      anchorReference="anchorPosition"
      anchorPosition={target ? { top: target.y, left: target.x } : undefined}
      slotProps={{ paper: { sx: { backgroundColor: alpha(neon.paper, 0.99),
        backgroundImage: 'none', border: `1px solid ${alpha(neon.purple, 0.4)}` } } }}>
      {r && (
        <Box sx={{ px: 1.6, py: 0.7, maxWidth: 300,
                   borderBottom: `1px solid ${alpha(neon.purple, 0.2)}` }}>
          <Typography sx={{ fontSize: TYPE.ui, color: neon.muted, lineHeight: 1.35 }}>
            {r.title}
          </Typography>
          <Typography sx={{ fontSize: TYPE.label, color: alpha(neon.muted, 0.9) }}>
            {r.revision > 0 ? `revision ${r.revision}` : 'no revision yet'}
            {r.pack_name ? ` · ${r.pack_name}` : ''}
          </Typography>
        </Box>
      )}
      <MenuItem onClick={() => { if (r) onOpen(r); onClose() }} sx={item}>
        <OpenIcon sx={{ ...iconSx('control'), mr: 1, color: neon.muted }} />
        Open
      </MenuItem>
      <MenuItem onClick={() => { if (r) onHistory(r); onClose() }} sx={item}>
        <HistoryIcon sx={{ ...iconSx('control'), mr: 1, color: neon.muted }} />
        History and activity
      </MenuItem>
      <MenuItem disabled={!r?.revision} onClick={() => { if (r) onDownload(r); onClose() }} sx={item}>
        <DownloadIcon sx={{ ...iconSx('control'), mr: 1, color: neon.muted }} />
        Download {r?.lint_errors ? '· blocked by lint' : 'zip'}
      </MenuItem>
      {onMove && <MenuItem disabled={!canMoveUp} sx={item} onClick={() => { onMove(-1); onClose() }}>
        Move up in report order
      </MenuItem>}
      {onMove && <MenuItem disabled={!canMoveDown} sx={item} onClick={() => { onMove(1); onClose() }}>
        Move down in report order
      </MenuItem>}
      <Divider sx={{ borderColor: alpha(neon.purple, 0.2), my: 0.4 }} />
      {tab === 'archive' && (
        <MenuItem disabled={!r || !isAdmin || remove.isPending} sx={{ ...item, color: neon.red }}
          onClick={() => {
            if (r && window.confirm(`Delete “${r.title}” with every revision and file? `
              + fate(retention.data))) remove.mutate(r.id)
          }}>
          Delete
        </MenuItem>
      )}
      {tab === 'archive' ? (
        <MenuItem disabled={!r || !isAdmin} onClick={() => { if (r) unarchive.mutate(r.id) }}
          sx={item}>
          <UnarchiveIcon sx={{ ...iconSx('control'), mr: 1, color: neon.muted }} />
          Return to reports
          {!isAdmin && (
            <Typography component="span" sx={{ fontSize: TYPE.micro, color: neon.muted, ml: 1 }}>
              admin
            </Typography>
          )}
        </MenuItem>
      ) : (
        <MenuItem disabled={!r || !isAdmin} onClick={() => { if (r) archive.mutate(r.id) }}
          sx={item}>
          <ArchiveIcon sx={{ ...iconSx('control'), mr: 1, color: neon.muted }} />
          Archive
          {!isAdmin && (
            <Typography component="span" sx={{ fontSize: TYPE.micro, color: neon.muted, ml: 1 }}>
              admin
            </Typography>
          )}
        </MenuItem>
      )}
    </Menu>
  )
}

export function TargetPicker({ project, value, onChange, disabled, emptyMeans }: {
  project: string; value: ReportTarget[]; onChange: (value: ReportTarget[]) => void; disabled?: boolean
  /** What picking nothing means, where nothing is a choice. */
  emptyMeans?: string
}) {
  const [search, setSearch] = useState('')
  const targets = useQuery({ queryKey: ['report-target-options', project, search],
    queryFn: ({ signal }) => api.targetPage({ project, q: search || undefined, limit: 40 }, signal) })
  return <Autocomplete multiple size="small" value={value} disabled={disabled}
    options={(targets.data?.items ?? []).map(t => ({ id: t.id, label: t.host }))}
    filterOptions={options => options} filterSelectedOptions loading={targets.isFetching}
    getOptionLabel={t => t.label} getOptionKey={t => t.id ?? t.label}
    isOptionEqualToValue={(a, b) => a.id === b.id && (a.id !== null || a.label === b.label)}
    onInputChange={(_, text) => setSearch(text)} onChange={(_, next) => onChange(next)}
    noOptionsText={targets.isError ? 'Could not load targets' : 'No matching targets'}
    renderInput={params => <TextField {...params} label="Targets"
      placeholder={emptyMeans && !value.length ? emptyMeans : 'Search project targets'}
      slotProps={emptyMeans ? { ...params.slotProps,
        inputLabel: { ...params.slotProps.inputLabel, shrink: true } } : params.slotProps} />} />
}

export function SeverityPicker({ value, onChange, disabled }: {
  value: string | null; onChange: (value: string | null) => void; disabled?: boolean
}) {
  return <TextField select size="small" label="Severity" value={value ?? ''} disabled={disabled}
    onChange={e => onChange(e.target.value || null)} sx={{ minWidth: 145 }}>
    <MenuItem value="">Unrated</MenuItem>
    {['critical', 'high', 'medium', 'low', 'info'].map(s => <MenuItem key={s} value={s}>
      {s === 'info' ? 'Informational' : s[0].toUpperCase() + s.slice(1)}</MenuItem>)}
  </TextField>
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unrated']
const severityName = (s: string) => s === 'info' ? 'Informational' : s[0].toUpperCase() + s.slice(1)
const GROUP_LABEL: Record<BulkGroup, string> = {
  finding: 'Finding', target: 'Target', all: 'All matches together',
}
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`

/** Progress of a batch. It runs on the server, so closing this stops nothing. */
function Batch({ job, onClose }: { job: BulkJob; onClose: () => void }) {
  const qc = useQueryClient()
  const live = useQuery({
    queryKey: ['report-batch', job.job_id],
    queryFn: () => api.reportBatch(job.job_id),
    initialData: job,
    refetchInterval: q => q.state.data?.status === 'running' ? 1000 : false,
  })
  const state = live.data
  useEffect(() => {
    if (state.status !== 'running') void qc.invalidateQueries({ queryKey: ['reports'] })
  }, [state.status, qc])
  const made = `Created ${state.report_ids.length} of ${count(state.total, 'report')}`
  return (
    <Box sx={{ px: 2, pb: 0.8, maxWidth: 866 }}>
      {live.isError && <LoadError e={live.error} />}
      <Alert variant="outlined" sx={{ fontSize: TYPE.cell }}
        severity={state.status === 'stopped' || state.failures.length ? 'warning'
          : state.status === 'done' ? 'success' : 'info'}
        action={<Button size="small" color="inherit" onClick={onClose}>Close</Button>}>
        {state.status === 'running' ? `${made}…` : `${made}.`}
        {state.stopped_reason && <Box>Stopped: {state.stopped_reason}</Box>}
        {state.failures.slice(0, 5).map((f, i) => <Box key={i}>Not created: {f.title}. {f.error}</Box>)}
        {state.failures.length > 5 && <Box>and {state.failures.length - 5} more not created.</Box>}
      </Alert>
      {state.status === 'running' && <LinearProgress variant="determinate" aria-label="Report creation progress"
        value={100 * (state.report_ids.length + state.failures.length) / state.total} />}
    </Box>
  )
}

/** Start one report by hand, or make one for everything a selection matches. */
export function NewReportBar({ project, onCreated, onClose }: {
  project: string
  onCreated: (id: number) => void
  onClose: () => void
}) {
  const [title, setTitle] = useState('')
  const [targets, setTargets] = useState<ReportTarget[]>([])
  const [severities, setSeverities] = useState<string[]>([])
  const [group, setGroup] = useState<BulkGroup | ''>('')
  const [aiEach, setAiEach] = useState(false)
  const [markdown, setMarkdown] = useState('')
  const [packRev, setPackRev] = useState<number | ''>('')
  const [selected, setSelected] = useState<Vuln[]>([])
  const [text, setText] = useState('')
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [confirm, setConfirm] = useState<{ preview: BulkPreview; changed: boolean } | null>(null)
  const [job, setJob] = useState<BulkJob | null>(null)
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const packs = useQuery({
    queryKey: ['report-packs', project],
    queryFn: () => api.reportPacks(project),
  })
  const usable = useMemo(
    () => (packs.data ?? []).filter((p) => p.latest_revision_id), [packs.data])
  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [search])
  const findings = useQuery({
    queryKey: ['vulns', project, 'report-source', query],
    queryFn: () => api.vulnPage({ project, q: query || undefined, limit: 30 }),
  })

  // With one usable report type there is nothing to choose, so it is
  // chosen: a one-option dropdown is a question with one answer.
  const revision = usable.find((p) => p.latest_revision_id === packRev)?.latest_revision_id
    ?? (usable.length === 1 ? usable[0].latest_revision_id : null)
  useEffect(() => { input.current?.focus() }, [])

  const targetIds = targets.flatMap(t => t.id === null ? [] : [t.id])
  const selection = revision == null ? null : {
    pack_revision_id: revision, finding_ids: selected.map(f => f.id), severities,
    target_ids: targetIds, group_by: group || undefined, draft: aiEach,
  }
  // Under the `vulns` key so that triaging a finding recounts it.
  const preview = useQuery({
    queryKey: ['vulns', project, 'report-preview', selection],
    queryFn: () => api.previewReports(project, selection!),
    enabled: selection !== null && job === null,
  })
  const matched = preview.data

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['reports'] })
    void qc.invalidateQueries({ queryKey: ['pack-usage'] })
  }
  // A single report has one severity: the filter's, when it names exactly one.
  const severity = severities.length === 1 ? severities[0] : null
  const go = useMutation({
    mutationFn: (draft: boolean) => {
      if (revision == null) throw new Error('Choose a report type')
      return draft ? api.draftReport(project, {
        title: title.trim() || undefined, pack_revision_id: revision, severity,
        target_ids: targetIds.length ? targetIds : undefined,
        finding_ids: selected.map((f) => f.id), text: text.trim() || undefined,
      }) : api.createReport(project, {
        title: title.trim() || 'Untitled report', pack_revision_id: revision,
        target_ids: targetIds, severity, markdown,
      })
    },
    onSuccess: refresh,
  })
  const create = (draft: boolean) => go.mutate(draft, { onSuccess: (r) => onCreated(r.id) })

  const request = (agreed: number) => ({
    ...selection!, confirm_count: agreed, title: title.trim() || undefined,
    markdown: aiEach ? undefined : markdown || undefined,
    text: aiEach ? text.trim() || undefined : undefined,
  })
  const make = useMutation({
    mutationFn: (agreed: number) => api.createReports(project, request(agreed)),
    onSuccess: (made) => {
      setConfirm(null)
      refresh()
      if (made.status === 'done' && made.report_ids.length === 1 && !made.failures.length) {
        onCreated(made.report_ids[0])
      } else setJob(made)
    },
    onError: async (error) => {
      // The count moved between asking and creating: ask again with the new one.
      if (!(error instanceof ApiError && error.status === 409 && error.message.includes('"count"'))) {
        setConfirm(null)
        return
      }
      const fresh = await preview.refetch()
      if (fresh.data) setConfirm({ preview: fresh.data, changed: true })
    },
  })
  /** Count again at the moment of asking, then confirm if there are many. */
  const start = useMutation({
    mutationFn: () => api.previewReports(project, selection!),
    onSuccess: (fresh) => {
      make.reset()
      if (fresh.confirm_required) setConfirm({ preview: fresh, changed: false })
      else if (fresh.count) make.mutate(fresh.count)
      else void preview.refetch()
    },
  })
  const busy = go.isPending || start.isPending || make.isPending
  const tooMany = !!matched && matched.count > matched.max_reports

  if (job) return <Batch job={job} onClose={onClose} />

  return (
    <Box sx={{ px: 2, pb: 0.8 }}>
      {packs.isError && <LoadError e={packs.error} />}
      <Stack spacing={1} sx={{ maxWidth: 850 }}>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <TextField select size="small" label="Report type" value={revision ?? ''}
            disabled={!usable.length || busy}
            onChange={(e) => setPackRev(Number(e.target.value))} sx={{ minWidth: 230 }}>
            {usable.map((p) => (
              <MenuItem key={p.id} value={p.latest_revision_id!}>
                {p.name}{p.builtin ? ' · starter' : ''} · r{p.latest_revision}
              </MenuItem>
            ))}
          </TextField>
          <TextField inputRef={input} size="small" label="Title (optional)" fullWidth
            value={title} disabled={busy} onChange={(e) => setTitle(e.target.value)} />
        </Stack>
        <Autocomplete multiple size="small" value={selected} disabled={busy}
          options={findings.data?.items ?? []} filterOptions={(options) => options}
          filterSelectedOptions loading={findings.isFetching}
          isOptionEqualToValue={(a, b) => a.id === b.id}
          getOptionKey={(f) => f.id} getOptionLabel={(f) => `#${f.id} ${f.title}`}
          onChange={(_, value) => setSelected(value)}
          onInputChange={(_, value) => setSearch(value)}
          noOptionsText={findings.isError ? 'Could not load findings' : 'No matching findings'}
          renderInput={(params) => <TextField {...params} label="Findings"
            placeholder={selected.length ? 'Search project findings' : 'All findings'}
            slotProps={{ ...params.slotProps,
              inputLabel: { ...params.slotProps.inputLabel, shrink: true } }} />} />
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <Box sx={{ flex: 1 }}><TargetPicker project={project} value={targets} onChange={setTargets}
            disabled={busy} emptyMeans="All Targets" /></Box>
          <TextField select size="small" label="Severity" value={severities} disabled={busy}
            onChange={e => setSeverities(e.target.value as unknown as string[])} sx={{ minWidth: 170 }}
            slotProps={{ inputLabel: { shrink: true }, select: { multiple: true, displayEmpty: true,
              renderValue: v => (v as string[]).map(severityName).join(', ') || 'Any severity' } }}>
            {SEVERITY_ORDER.slice(0, 5).map(s => <MenuItem key={s} value={s}>{severityName(s)}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="One report per" sx={{ minWidth: 200 }}
            value={group || matched?.group_by || ''} disabled={busy}
            onChange={e => setGroup(e.target.value as BulkGroup)}>
            {(Object.keys(GROUP_LABEL) as BulkGroup[]).map(g =>
              <MenuItem key={g} value={g}>{GROUP_LABEL[g]}</MenuItem>)}
          </TextField>
        </Stack>
        <TextField size="small" multiline minRows={2} maxRows={8}
          label="Authored Markdown (blank: filled in from the findings)"
          value={markdown} disabled={busy || aiEach} onChange={e => setMarkdown(e.target.value)} />
        <Box component="details" sx={{ '& summary': { cursor: 'pointer', mb: 1 } }}>
          <summary>Optional AI drafting from selected sources</summary>
          <Stack spacing={1} sx={{ alignItems: 'flex-start' }}>
            <FormControlLabel label="Write each created report with AI (one model call per report)"
              control={<Checkbox size="small" checked={aiEach} disabled={busy}
                onChange={e => setAiEach(e.target.checked)} />} />
            <TextField size="small" multiline minRows={2} maxRows={6} label="Source text (optional)"
              fullWidth placeholder="Paste notes, documentation, or additional context"
              helperText="Drafting sends the selected sources to the server’s configured AI provider. Don’t paste secrets."
              value={text} disabled={busy} onChange={(e) => setText(e.target.value)} />
            <Button size="small" disabled={revision == null || busy
              || (!selected.length && (!text.trim() || !targetIds.length))} onClick={() => create(true)}>
              {go.isPending && go.variables ? 'Drafting…' : 'Draft one report from these sources'}
            </Button>
          </Stack>
        </Box>
        {matched && <Typography role="status" sx={{ fontSize: TYPE.body, color: neon.muted }}>
          {matched.count
            ? `Matches ${count(matched.findings, 'finding')} on ${count(matched.targets, 'target')}: ${count(matched.count, 'report')}.`
            : 'No findings match this selection.'}
          {matched.excluded_dismissed > 0
            && ` ${matched.excluded_dismissed} false positive or verified benign left out.`}
          {tooMany && ` One batch makes at most ${matched.max_reports}; narrow the selection.`}
        </Typography>}
        {revision == null && usable.length > 1 && <Typography role="status" sx={{ fontSize: TYPE.body, color: neon.muted }}>
          Choose a report type to see how many reports match.
        </Typography>}
        {preview.isError && <LoadError e={preview.error} />}
        <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
          <Button component="label" size="small" sx={{ mr: 'auto !important' }} disabled={busy || aiEach}>
            Import Markdown
            <input type="file" hidden accept=".md,.markdown,text/markdown,text/plain" onChange={async e => {
              const f = e.target.files?.[0]; if (f) setMarkdown(await f.text()); e.target.value = ''
            }} />
          </Button>
          <Button size="small" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button size="small" disabled={revision == null || !targetIds.length || busy}
            title={targetIds.length ? undefined : 'Choose targets to start a single report by hand'}
            onClick={() => create(false)}>{markdown ? 'Create one from Markdown' : 'Start blank'}</Button>
          <Button size="small" variant="contained" disabled={!matched?.count || tooMany || busy}
            onClick={() => start.mutate()}>
            {make.isPending ? 'Creating…'
              : matched?.count ? `Create ${count(matched.count, 'report')}` : 'Create reports'}
          </Button>
        </Stack>
      </Stack>
      {usable.length === 0 && packs.isSuccess && (
        <Typography sx={{ fontSize: TYPE.label, color: alpha(neon.muted, 0.9), mt: 0.6 }}>
          This engagement has no report type to start a report under. Clone a
          starter in Report types — a report pins the rules it was written to.
        </Typography>
      )}
      {go.isError && <LoadError e={go.error} />}
      {start.isError && <LoadError e={start.error} />}
      {make.isError && !confirm && <LoadError e={make.error} />}
      {confirm && (
        <Dialog open onClose={() => { if (!make.isPending) setConfirm(null) }} maxWidth="xs" fullWidth
          slotProps={{ paper: { sx: dialogPaper } }}>
          <DialogTitle sx={titleSx}>Create {count(confirm.preview.count, 'report')}?</DialogTitle>
          <DialogContent>
            <Stack spacing={1.2} sx={{ mt: 1.5, fontSize: TYPE.body }}>
              {confirm.changed && <Alert severity="warning" variant="outlined">
                The matching findings changed. This is the new total.</Alert>}
              <Box>
                This will create <b>{confirm.preview.count} reports</b> in {project} from{' '}
                {count(confirm.preview.findings, 'finding')} on {count(confirm.preview.targets, 'target')},
                one per {GROUP_LABEL[confirm.preview.group_by].toLowerCase()}.
              </Box>
              <Box component="ul" sx={{ m: 0, pl: 2.5 }} aria-label="Reports by severity">
                {SEVERITY_ORDER.filter(s => confirm.preview.by_severity[s]).map(s =>
                  <li key={s}>{severityName(s)}: {confirm.preview.by_severity[s]}</li>)}
              </Box>
              {confirm.preview.excluded_dismissed > 0 && <Box sx={{ color: neon.muted }}>
                {confirm.preview.excluded_dismissed} false positive or verified benign left out.</Box>}
              {aiEach && <Box>Each report is written by the configured model:{' '}
                {confirm.preview.count} model calls against the project’s budget.</Box>}
            </Stack>
          </DialogContent>
          <DialogActions sx={{ px: 3, pb: 2 }}>
            <Button onClick={() => setConfirm(null)} disabled={make.isPending}
              sx={{ color: neon.muted }}>Cancel</Button>
            <Button variant="contained" disabled={make.isPending || !confirm.preview.count
              || confirm.preview.count > confirm.preview.max_reports}
              onClick={() => make.mutate(confirm.preview.count)}>
              {make.isPending ? 'Creating…' : `Create ${count(confirm.preview.count, 'report')}`}
            </Button>
          </DialogActions>
        </Dialog>
      )}
    </Box>
  )
}

/** Download a zip: plain, or AES-256 under a password used once. */
export function DownloadMenu({ report, onClose }: {
  report: Report; onClose: () => void
}) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const plain = () => {
    // A plain link, so the browser downloads rather than the tab buffering
    // a few megabytes through fetch. The session cookie carries the auth.
    window.location.href = api.reportZipUrl(report.id)
    onClose()
  }
  const encrypted = async () => {
    setBusy(true); setErr(null)
    try {
      const res = await fetch(api.reportZipUrl(report.id), {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      })
      if (!res.ok) {
        let msg = `${res.status} ${res.statusText}`
        try { const b = await res.json(); if (b?.detail) msg = String(b.detail) } catch { /* keep */ }
        throw new Error(msg)
      }
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${report.title.replace(/[^A-Za-z0-9._-]+/g, '-')}-r${report.revision}-encrypted.zip`
      document.body.appendChild(a); a.click(); a.remove()
      setTimeout(() => URL.revokeObjectURL(url), 10_000)
      onClose()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  // The lint gate is the server's; this says so before the request rather
  // than after a 409 the browser would show as a download that did not
  // happen.
  if (report.lint_errors) {
    return (
      <Dialog open onClose={onClose} maxWidth="xs" fullWidth
        slotProps={{ paper: { sx: dialogPaper } }}>
        <DialogTitle sx={titleSx}>Download</DialogTitle>
        <DialogContent>
          <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell, mt: 1.5 }}>
            This report has {report.lint_errors} lint error(s). Fix them in the
            editor before it leaves the building.
          </Alert>
        </DialogContent>
        <DialogActions><Button onClick={onClose} sx={{ color: neon.muted }}>Close</Button></DialogActions>
      </Dialog>
    )
  }

  return (
    <Dialog open onClose={onClose} maxWidth="xs" fullWidth
      slotProps={{ paper: { sx: dialogPaper } }}>
      <DialogTitle sx={titleSx}>Download · revision {report.revision}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1.5 }}>
          <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
            A zip with report.md, images/, evidence/ and companion/ — the
            directory a customer opens.
          </Typography>
          <Button variant="outlined" onClick={plain}
            sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.5) }}>
            Plain zip
          </Button>
          <Divider sx={{ borderColor: alpha(neon.purple, 0.25) }} />
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
            <LockIcon sx={{ ...iconSx('control'), color: neon.muted }} />
            <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
              AES-256, for a customer who will be sent it by mail
            </Typography>
          </Stack>
          <TextField size="small" fullWidth label="Password" type="password"
            value={password} onChange={(e) => setPassword(e.target.value)}
            helperText="At least 8 characters. Used once and never stored." />
          {err && <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>{err}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button variant="outlined" disabled={password.length < 8 || busy}
          onClick={encrypted}
          sx={{ color: neon.text, borderColor: alpha(neon.muted, 0.5) }}>
          {busy ? <CircularProgress size={14} /> : 'Encrypted zip'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** A section that folds, used by the Archive tab's two record sections.
 *  Closed by default: the archived reports are what the tab is for. */
function Folding({ title, count, children }: {
  title: string; count: number | null; children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  return (
    <Box>
      <Button size="small" onClick={() => setOpen(!open)} disableRipple
        startIcon={open ? <ExpandLessIcon sx={iconSx('control')} />
                        : <ExpandMoreIcon sx={iconSx('control')} />}
        sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui, px: 0.5,
              '&:hover': { color: neon.text, bgcolor: 'transparent' } }}>
        {title}{count != null ? ` (${count})` : ''}
      </Button>
      {open && <Box sx={{ pl: 3.2, pt: 0.6 }}>{children}</Box>}
    </Box>
  )
}

/** The Archive tab: archived reports — returned to the reports tab when
 *  they are wanted again — then, folded away beneath, what happened to
 *  this engagement's reports and the retired generator's output. */
export function ArchivePanel({ project }: { project: string }) {
  const legacy = useQuery({ queryKey: ['legacy-reports', project],
                            queryFn: () => api.legacyReports(project) })
  const events = useQuery({ queryKey: ['report-activity', project],
                            queryFn: () => api.reportActivity(project, 40) })

  return (
    <Box sx={{ px: 2, pt: 1, pb: 1, display: 'flex', flexDirection: 'column', gap: 0.6 }}>
      <Folding title="Report activity" count={events.data?.length ?? null}>
        {events.isLoading && <Loading />}
        {events.isError && <LoadError e={events.error} />}
        {events.isSuccess && (events.data ?? []).length === 0 && (
          <Typography sx={{ fontSize: TYPE.body, color: alpha(neon.muted, 0.9) }}>
            Nothing has been shared, edited or archived on this engagement yet.
          </Typography>
        )}
        <Stack divider={<Divider sx={{ borderColor: alpha(neon.purple, 0.14) }} />}>
          {(events.data ?? []).map((e: ReportEvent) => (
            <Stack key={e.id} direction="row" spacing={1.2}
              sx={{ alignItems: 'baseline', py: 0.5 }}>
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted, minWidth: 58 }}>
                {e.kind}
              </Typography>
              <Typography sx={{ fontSize: TYPE.body, color: neon.text, flex: 1 }}>
                {e.actor ?? 'someone'}
                {e.recipient ? ` → ${e.recipient}` : ''}
                {e.revision ? ` · r${e.revision}` : ''}
                {e.detail ? ` · ${e.detail}` : ''}
              </Typography>
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                {new Date(e.at).toLocaleString()}
              </Typography>
            </Stack>
          ))}
        </Stack>
      </Folding>

      <Folding title="Generated reports (retired)" count={legacy.data?.length ?? null}>
        <Typography sx={{ fontSize: TYPE.label, color: alpha(neon.muted, 0.9), mb: 1 }}>
          Produced by the old PDF/DOCX generator and kept read-only as a
          record. The generator can no longer rebuild one; a copy downloads
          only if one was stored.
        </Typography>
        {legacy.isLoading && <Loading />}
        {legacy.isError && <LoadError e={legacy.error} />}
        {legacy.isSuccess && (legacy.data ?? []).length === 0 && (
          <Typography sx={{ fontSize: TYPE.body, color: alpha(neon.muted, 0.9) }}>
            No generated reports on this engagement.
          </Typography>
        )}
        <Stack spacing={0.4}>
          {(legacy.data ?? []).map((r) => (
            <Stack key={r.id} direction="row" spacing={1} sx={{ alignItems: 'baseline' }}>
              <Typography sx={{ fontSize: TYPE.body, flex: 1 }}>{r.title}</Typography>
              <Typography sx={{ fontSize: TYPE.label, color: neon.muted }}>
                {r.kind} · {r.status}
              </Typography>
              <Button size="small" variant="text"
                href={`/api/reports/legacy/${r.id}/download?format=pdf`}
                sx={{ fontSize: TYPE.label, color: neon.muted, minWidth: 0 }}>PDF</Button>
              <Button size="small" variant="text"
                href={`/api/reports/legacy/${r.id}/download?format=docx`}
                sx={{ fontSize: TYPE.label, color: neon.muted, minWidth: 0 }}>DOCX</Button>
            </Stack>
          ))}
        </Stack>
      </Folding>
    </Box>
  )
}

/** Clone a report type INTO this engagement, named here rather than in a
 *  second dialog. The name defaults to the source's, and the confirmation
 *  says the one thing that matters: reports already pinned to the source
 *  are not affected. */
export function CloneDialog({ source, project, onClose, onCloned }: {
  source: number; project: string; onClose: () => void; onCloned: (id: number) => void
}) {
  const [name, setName] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const src = useQuery({ queryKey: ['report-pack', source],
                         queryFn: () => api.reportPack(source) })
  const shown = name ?? (src.data ? `${src.data.name} — ${project}` : '')
  const clone = useMutation({
    mutationFn: () => api.clonePack(source, { name: shown.trim(), project }),
    onSuccess: (p) => onCloned(p.id),
    onError: (e) => setErr(e instanceof Error ? e.message : String(e)),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="xs" fullWidth
      slotProps={{ paper: { sx: dialogPaper } }}>
      <DialogTitle sx={titleSx}>Copy a report type into {project}</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ mt: 1.5 }}>
          {err && <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>{err}</Alert>}
          {src.isError && <LoadError e={src.error} />}
          <TextField size="small" fullWidth label="Name" value={shown}
            onChange={(e) => setName(e.target.value)} autoFocus />
          <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
            Copies the newest revision into this engagement as its own report
            type, revision 1. Change it freely: reports pinned to the source
            keep the rules they were written under.
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button variant="outlined" disabled={!shown.trim() || !src.data || clone.isPending}
          onClick={() => clone.mutate()}
          sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5) }}>
          {clone.isPending ? 'Copying…' : 'Copy report type'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** Import an exported report type. The dialog holds the file's TEXT,
 *  read before it opens: it then has a string to edit rather than a File
 *  handle the browser has already released. */
export function ImportDialog({ project, initial, onClose, onImported }: {
  project: string; initial: string | null; onClose: () => void
  onImported: (id: number) => void
}) {
  const [text, setText] = useState(initial ?? '')
  const [replace, setReplace] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const imp = useMutation({
    mutationFn: () => api.importPack(project, JSON.parse(text), replace),
    onSuccess: (p) => onImported(p.id),
    onError: (e) => setErr(e instanceof Error ? e.message : String(e)),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth
      slotProps={{ paper: { sx: dialogPaper } }}>
      <DialogTitle sx={titleSx}>Import a report type into {project}</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ mt: 1.5 }}>
          {err && <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>{err}</Alert>}
          <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>
            Paste the contents of <b>pack.json</b> from an exported report type
            zip. Its sha256 is checked, so an edited export is refused rather
            than silently imported.
          </Typography>
          <TextField multiline minRows={8} fullWidth value={text}
            onChange={(e) => setText(e.target.value)}
            slotProps={{ input: { sx: { fontFamily: 'inherit', fontSize: TYPE.cell } } }} />
          <Chip size="small" variant="outlined" clickable
            label={replace ? 'replacing existing' : 'add revision'}
            color={replace ? 'warning' : 'default'}
            onClick={() => setReplace(!replace)}
            sx={{ alignSelf: 'flex-start' }} />
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button variant="outlined" disabled={!text.trim() || imp.isPending}
          onClick={() => imp.mutate()}
          sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5) }}>Import</Button>
      </DialogActions>
    </Dialog>
  )
}

export function Loading() {
  return <Stack direction="row" spacing={1} sx={{ alignItems: 'center', py: 1 }}>
    <CircularProgress size={12} sx={{ color: neon.muted }} />
    <Typography sx={{ fontSize: TYPE.body, color: neon.muted }}>loading…</Typography>
  </Stack>
}

export function LoadError({ e }: { e: unknown }) {
  return (
    <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>
      {e instanceof Error ? e.message : 'could not load this'}
    </Alert>
  )
}

export { SHARE }
