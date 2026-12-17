import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, IconButton, Stack, Tab, Tabs, Tooltip, Typography,
  alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddOutlined'
import MoreIcon from '@mui/icons-material/MoreVert'
import type { ColumnDef } from '../lib/columns'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Report } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useLive } from '../lib/useLive'
import { useRouteParam, useRouteReport, useTab } from '../lib/route'
import { DataTable } from '../components/DataTable'
import { TAB_SX, neon } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { ReportsHeaderBar } from './reportsHeader'
import {
  ArchivePanel, DownloadMenu, NewReportBar, ReportRowMenu, ShareDialog,
  type RowTarget,
} from './reportsWidgets'
import { ReportEditor } from './ReportEditor'
import { PacksPanel } from './PacksPanel'

/**
 * Reports: the report store, as a document workspace.
 *
 * Three tabs, and the split is the product's own vocabulary:
 *
 *   Reports       the drafts and issued reports, in a table you can scroll
 *   Report types  the authoring rules, versioned, cloned and edited
 *   Archive       archived reports, and above them the two records kept
 *                 for the retried generator and the activity feed
 *
 * The internal identifiers keep the old word: the table is `report_packs`,
 * the route `/api/reports/packs`, the panel `PacksPanel`. Only the copy a
 * person reads says "report type".
 *
 * The table is the DataTable the rest of the app uses, because a table
 * with a page of its own scrollbar is a table you cannot reach the end
 * of — see the warnings in DataTable and CLAUDE.md. Its row is what the
 * table has always had: the title opens the report, and every other
 * action is in one menu. A row carrying four icon buttons said nothing
 * about which one did what, and two of them did the same thing.
 *
 * A report is never edited in a dialog: opening one swaps the table for
 * the editor, which holds the markdown, the preview, the attachments,
 * the history and the lint. That is a lot of state, and a dialog would
 * force it into a small box with no room for a diff.
 *
 * Starting ONE is not a dialog: a title and a report type sit on the
 * toolbar. See NewReportBar.
 */

const TABS = ['reports', 'packs', 'archive'] as const
type Tab = (typeof TABS)[number]

/** How a share state reads, and what colour it is. The three answers are
 *  DIFFERENT FACTS and the third is not "shared with changes" rounded
 *  down to "shared": the customer holds an out-of-date copy. */
export const SHARE: Record<string, { label: string; color: string }> = {
  '': { label: 'Not marked shared', color: neon.muted },
  shared: { label: 'Shared', color: neon.green },
  changed: { label: 'Changed since shared', color: neon.yellow },
}

/** The lint column, and what it means for the report leaving. Gating is
 *  the server's (share and download both refuse on errors); this is the
 *  same fact said before the button is pressed. */
export function lintLabel(r: Pick<Report, 'lint_errors' | 'lint_warnings'>) {
  if (r.lint_errors) return { label: `${r.lint_errors} error${r.lint_errors === 1 ? '' : 's'}`, color: neon.red }
  if (r.lint_warnings) return { label: `${r.lint_warnings} note${r.lint_warnings === 1 ? '' : 's'}`, color: neon.yellow }
  return { label: 'Clean', color: neon.green }
}

function when(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  const now = Date.now()
  const mins = Math.round((now - d.getTime()) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  if (mins < 60 * 24) return `${Math.round(mins / 60)}h ago`
  return d.toLocaleDateString()
}

export function ReportsView({ project }: { project: string | null }) {
  const { canWrite, isAdmin } = useAuth()
  const [tab, setTab] = useTab(TABS, 'reports', useRouteParam('tab'))
  // The report being edited lives in the URL, like the finding on the
  // Vulns page: a report can be linked to, reloaded, and closed with Back.
  const [openId, setOpenId] = useRouteReport()
  // Which pane the editor opens on. The row's History action has to be
  // able to say "history" somewhere; the editor reads `?pane=` once.
  const pane = useRouteParam('pane')
  const [creating, setCreating] = useState(false)
  const [sharing, setSharing] = useState<Report | null>(null)
  const [downloading, setDownloading] = useState<Report | null>(null)
  const [menu, setMenu] = useState<RowTarget | null>(null)
  const qc = useQueryClient()
  useLive(!!project)

  const list = useQuery({
    queryKey: ['reports', project, tab === 'archive'],
    queryFn: () => api.reports(project!, tab === 'archive'),
    enabled: !!project && tab !== 'packs' && openId === null,
  })
  const storage = useQuery({ queryKey: ['report-blob-storage'], queryFn: api.blobStorage })

  /** Every action from a row ends here, so the report and the archive
   *  list are both refreshed however the row was acted on. */
  const afterMutation = () => {
    void qc.invalidateQueries({ queryKey: ['reports'] })
  }

  const tabs = (
    <Tabs value={tab} onChange={(_, v: Tab) => setTab(v)}
      sx={{ minHeight: 34, flex: 1 }}>
      <Tab value="reports" label="Reports" sx={TAB_SX} />
      <Tab value="packs" label="Report types" sx={TAB_SX} />
      <Tab value="archive" label="Archive" sx={TAB_SX} />
    </Tabs>
  )

  const columns: ColumnDef<Report>[] = useMemo(() => [
    {
      // The title IS the open action. No glow, no icon beside it saying
      // the same: opening a report is what a document is for.
      field: 'title', headerName: 'Title', flex: 3, minWidth: 240,
      renderCell: (p) => (
        <Box onClick={(e) => { e.stopPropagation(); setOpenId(p.row.id) }}
          title={`Open ${p.value}`}
          sx={{ fontWeight: 600, color: neon.text, overflow: 'hidden',
                textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                textDecoration: 'underline', textDecorationColor: 'transparent',
                cursor: 'pointer', '&:hover': { textDecorationColor: alpha(neon.text, 0.5) } }}>
          {p.value}
        </Box>
      ),
    },
    {
      field: 'pack_name', headerName: 'Report type', width: 170,
      renderCell: (p) => <Box sx={{ color: neon.muted, overflow: 'hidden',
        textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
        title={p.value ?? ''}>{p.value ?? '—'}</Box>,
    },
    {
      field: 'revision', headerName: 'Revision', width: 84, type: 'number',
      renderCell: (p) => <Box sx={{ color: p.row.revision > 0 ? neon.text : neon.muted }}>
        {p.row.revision > 0 ? `r${p.row.revision}` : '—'}</Box>,
    },
    {
      field: 'author', headerName: 'Author', width: 130,
      renderCell: (p) => <Box sx={{ color: neon.muted, overflow: 'hidden',
        textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
        title={p.value ?? ''}>{p.value ?? '—'}</Box>,
    },
    {
      field: 'updated_at', headerName: 'Modified', width: 110,
      renderCell: (p) => <Tooltip title={new Date(p.value).toLocaleString()}>
        <Box sx={{ color: neon.muted }}>{when(p.value)}</Box></Tooltip>,
    },
    {
      field: 'files', headerName: 'Files', width: 62, type: 'number',
      renderCell: (p) => <Box sx={{ color: neon.muted }}>{p.value || '—'}</Box>,
    },
    {
      field: 'approved', headerName: 'Review', width: 122,
      renderCell: ({ row }) => <Box sx={{ color: row.approved ? neon.green : neon.muted }}
        title={row.approved ? `Approved by ${row.reviewed_by ?? 'an operator'}` : undefined}>
        {row.approved ? 'Approved' : 'Needs review'}
      </Box>,
    },
    {
      field: 'share_state', headerName: 'Sharing', width: 172,
      renderCell: (p) => {
        const s = SHARE[p.value] ?? SHARE['']
        // The state is a fact, not a status light: the word says which
        // of the three answers it is, and the colour only distinguishes
        // "never" from "shared" from "the customer holds an older copy".
        return <Box sx={{ color: s.color, whiteSpace: 'nowrap' }}
          title={p.row.last_shared_at
            ? `Last recorded share ${new Date(p.row.last_shared_at).toLocaleString()}`
            : 'No share has been recorded for this report'}>
          {s.label}
        </Box>
      },
    },
    {
      field: 'lint_errors', headerName: 'Validation', width: 104,
      renderCell: (p) => {
        const l = lintLabel(p.row)
        return <Box sx={{ color: l.color, whiteSpace: 'nowrap' }}
          title={p.row.lint_errors
            ? 'Errors block download and record-share until they are fixed'
            : 'No errors. Warnings do not block anything.'}>{l.label}</Box>
      },
    },
    {
      field: 'id', headerName: '', width: 44, sortable: false, filterable: false,
      renderCell: (p: { row: Report }) => (
        <Box onClick={(e) => e.stopPropagation()}>
          <Tooltip title="Actions">
            <IconButton size="small" aria-label={`Actions for ${p.row.title}`}
              onClick={(e) => {
                e.stopPropagation()
                const r = (e.currentTarget as HTMLElement).getBoundingClientRect()
                setMenu({ report: p.row, x: r.right, y: r.bottom })
              }}>
              <MoreIcon sx={{ fontSize: ICON.control, color: neon.muted }} />
            </IconButton>
          </Tooltip>
        </Box>
      ),
    },
  ], [setOpenId])

  if (!project) {
    return (
      <Box sx={{ p: 4 }}>
        <Alert severity="info" variant="outlined" sx={{ fontSize: TYPE.cell }}>
          Choose an engagement in the header — a report is written about one
          project, and the report types that govern it belong to it.
        </Alert>
      </Box>
    )
  }

  if (openId !== null) {
    return (
      <ReportEditor id={openId} project={project} initialPane={pane}
        onClose={() => setOpenId(null)} />
    )
  }

  const rows = list.data ?? []

  return (
    <>
      <Box sx={{ px: 2, pt: 1 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          {tabs}
          {tab === 'reports' && !creating && canWrite(project) && (
            <Button size="small" startIcon={<AddIcon />}
              onClick={() => setCreating(true)}
              sx={{ color: neon.muted, textTransform: 'none', fontSize: TYPE.ui,
                    '&:hover': { color: neon.text } }}>
              New report
            </Button>
          )}
        </Stack>
        {storage.data && !storage.data.encrypted && tab !== 'packs' && (
          <Typography sx={{ fontSize: TYPE.label, color: alpha(neon.muted, 0.95), pb: 0.6 }}>
            Attachments are stored unencrypted: no report blob key is configured.
            {storage.data.error ? ` ${storage.data.error}` : ''}
          </Typography>
        )}
      </Box>

      {tab === 'reports' && creating && canWrite(project) && (
        <NewReportBar key={project} project={project}
          onClose={() => setCreating(false)}
          onCreated={(id) => {
            setCreating(false)
            setOpenId(id)
          }} />
      )}

      {tab === 'packs' ? (
        <PacksPanel project={project} />
      ) : tab === 'archive' ? (
        // The table stays the table on this tab: archived reports are
        // found, opened and brought back the same way live ones are,
        // and the two records beneath it are the tab's footnote.
        <>
          <ReportsHeaderBar tab={tab} />
          {list.isError && (
            <Box sx={{ px: 2, pb: 1 }}>
              <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>
                {list.error instanceof Error ? list.error.message : 'could not load the archive'}
              </Alert>
            </Box>
          )}
          <DataTable
            rows={rows}
            columns={columns}
            loading={list.isLoading}
            error={list.isError ? (list.error as Error) : null}
            tableId="reports-archive"
            note={rows.length ? undefined : 'Nothing archived on this engagement.'}
          />
          <ArchivePanel project={project} />
        </>
      ) : (
        <>
          <ReportsHeaderBar tab={tab} />
          {list.isError && (
            <Box sx={{ px: 2, pb: 1 }}>
              <Alert severity="error" variant="outlined" sx={{ fontSize: TYPE.cell }}>
                {list.error instanceof Error ? list.error.message : 'could not load reports'}
              </Alert>
            </Box>
          )}
          <DataTable
            rows={rows}
            columns={columns}
            loading={list.isLoading}
            error={list.isError ? (list.error as Error) : null}
            tableId="reports"
            note={rows.length ? undefined : 'No reports yet. Start one with New report.'}
          />
        </>
      )}

      <ReportRowMenu target={menu} tab={tab === 'archive' ? 'archive' : 'reports'}
        canWrite={canWrite(project)} isAdmin={isAdmin(project)}
        onClose={() => setMenu(null)}
        onOpen={(r) => { setOpenId(r.id) }}
        onHistory={(r) => { setOpenId(r.id, 'history') }}
        onShare={setSharing}
        onDownload={setDownloading}
        onArchived={afterMutation} />
      {sharing && (
        <ShareDialog report={sharing} onClose={() => setSharing(null)}
          onDone={() => {
            setSharing(null)
            // A share is derived state: the newest share event against
            // the current revision. Nothing is stored, so the row only
            // changes once both lists are re-read.
            afterMutation()
            void qc.invalidateQueries({ queryKey: ['report', sharing.id] })
            void qc.invalidateQueries({ queryKey: ['report-events', sharing.id] })
          }} />
      )}
      {downloading && (
        <DownloadMenu report={downloading} onClose={() => setDownloading(null)} />
      )}
    </>
  )
}

/** The chip look the rest of the app gives a state. Kept exported for the
 *  panels that still show one; the reports table itself says its states
 *  in words. */
export const tag = (c: string) => ({
  height: 18, fontSize: TYPE.label, bgcolor: alpha(c, 0.14), color: c,
  border: `1px solid ${alpha(c, 0.4)}`,
})
