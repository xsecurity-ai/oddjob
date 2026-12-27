import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, IconButton, Stack, Tab, Tabs, Tooltip, Typography, ToggleButton, ToggleButtonGroup,
  alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddOutlined'
import MoreIcon from '@mui/icons-material/MoreVert'
import type { ColumnDef } from '../lib/columns'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Report } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useLive } from '../lib/useLive'
import { useRouteParam, useRouteReport, useTab } from '../lib/route'
import { DataTable } from '../components/DataTable'
import { TAB_SX, neon, themed } from '../theme'
import { ICON, TYPE } from './reportStyles'
import { ReportsHeaderBar } from './reportsHeader'
import {
  ArchivePanel, DownloadMenu, NewReportBar, ReportRowMenu,
  type RowTarget,
} from './reportsWidgets'
import { ReportEditor } from './ReportEditor'
import { PacksPanel } from './PacksPanel'

/**
 * Reports: the report store, as a document workspace.
 *
 * Two views, and the split is the product's own vocabulary:
 *
 *   Reports       the drafts and issued reports, in a table you can scroll
 *   Report types  the authoring rules, versioned, cloned and edited
 *   Archive is a filter within Reports, alongside the retired generator's records.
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
export const SHARE: Record<string, { label: string; color: string }> = themed(() => ({
  '': { label: 'Not marked shared', color: neon.muted },
  shared: { label: 'Marked shared', color: neon.green },
  changed: { label: 'Older revision shared', color: neon.yellow },
}))

/** The lint column, and what it means for the report leaving. Gating is
 *  the server's (share and download both refuse on errors); this is the
 *  same fact said before the button is pressed. */
export function lintLabel(r: Pick<Report, 'lint_errors' | 'lint_warnings'>) {
  if (r.lint_errors) return { label: `${r.lint_errors} error${r.lint_errors === 1 ? '' : 's'}`, color: neon.red }
  if (r.lint_warnings) return { label: `${r.lint_warnings} note${r.lint_warnings === 1 ? '' : 's'}`, color: neon.yellow }
  return { label: 'Clean', color: neon.green }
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
  const [downloading, setDownloading] = useState<Report | null>(null)
  const [menu, setMenu] = useState<RowTarget | null>(null)
  const qc = useQueryClient()
  const move = useMutation({ mutationFn: ({ id, position }: { id: number; position: number }) => api.moveReport(id, position),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['reports'] }) })
  useLive(!!project)

  const list = useQuery({
    queryKey: ['reports', project, tab === 'archive'],
    queryFn: () => api.reports(project!, tab === 'archive'),
    enabled: !!project && tab !== 'packs' && openId === null,
  })
  const storage = useQuery({ queryKey: ['report-blob-storage'], queryFn: api.blobStorage })
  // Stored positions can have gaps after archiving. Movement takes a rank in the
  // active list, independent of table sorting or the report's permanent number.
  const ranks = useMemo(() => new Map((list.data ?? []).map((r, i) => [r.id, i + 1])), [list.data])

  /** Every action from a row ends here, so the report and the archive
   *  list are both refreshed however the row was acted on. */
  const afterMutation = () => {
    void qc.invalidateQueries({ queryKey: ['reports'] })
  }

  const tabs = (
    <Tabs value={tab === 'archive' ? 'reports' : tab} onChange={(_, v: Tab) => setTab(v)}
      sx={{ minHeight: 34, flex: 1 }}>
      <Tab value="reports" label="Reports" sx={TAB_SX} />
      <Tab value="packs" label="Report types" sx={TAB_SX} />
    </Tabs>
  )

  const columns: ColumnDef<Report>[] = useMemo(() => [
    {
      field: 'title', headerName: 'Report', flex: 3, minWidth: 240,
      renderCell: ({ row }) => {
        const meta = [row.number ? `${row.project_code}-${String(row.number).padStart(3, '0')}` : '',
          row.pack_name].filter(Boolean).join(' · ')
        return <Box component="button" type="button" onClick={e => { e.stopPropagation(); setOpenId(row.id) }}
          sx={{ minWidth: 0, p: 0, border: 0, background: 'none', textAlign: 'left', font: 'inherit',
            color: neon.text, cursor: 'pointer', '&:hover > :first-child': { textDecoration: 'underline' } }}>
          <Typography noWrap title={row.title} sx={{ fontSize: 'inherit', fontWeight: 600, lineHeight: 1.25 }}>{row.title}</Typography>
          {meta && <Typography noWrap sx={{ fontSize: TYPE.micro, color: neon.muted, lineHeight: 1.25 }}>{meta}</Typography>}
        </Box>
      },
    },
    {
      field: 'severity', headerName: 'Severity', width: 100,
      renderCell: ({ row }) => row.severity === 'info' ? 'Informational'
        : row.severity ? row.severity[0].toUpperCase() + row.severity.slice(1) : 'Unrated',
    },
    {
      field: 'targets', headerName: 'Targets', flex: 1.5, minWidth: 155,
      valueGetter: (_value, row) => row.targets.map(t => t.label).join(', '),
      renderCell: ({ row }) => <Box title={row.targets.map(t => t.label).join(', ')} sx={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        {row.targets.map(t => t.label).join(', ') || 'Unlinked'}</Box>,
    },
    {
      field: 'share_state', headerName: 'Status', width: 185,
      valueGetter: (_value, row) => row.revision ? `${row.approved ? 'Approved' : 'Needs review'} · ${(SHARE[row.share_state] ?? SHARE['']).label}` : 'Legacy report',
      renderCell: ({ row }) => {
        const share = SHARE[row.share_state] ?? SHARE['']
        if (!row.revision) return <Box sx={{ color: neon.muted }}>Legacy report</Box>
        return <Box component="button" type="button" onClick={e => { e.stopPropagation(); setOpenId(row.id) }}
          aria-label={`Review and sharing for ${row.title}: ${row.approved ? 'Approved' : 'Needs review'}, ${share.label}`}
          sx={{ p: 0, border: 0, background: 'none', textAlign: 'left', font: 'inherit',
            lineHeight: 1.25, cursor: 'pointer', '&:hover > :first-child': { textDecoration: 'underline' } }}>
          <Box sx={{ color: row.approved ? neon.green : neon.text }}>{row.approved ? 'Approved' : 'Needs review'}</Box>
          <Box sx={{ color: share.color, fontSize: TYPE.micro }}>{share.label}</Box>
        </Box>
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
  const rank = menu ? ranks.get(menu.report.id) : undefined

  return (
    <>
      <Box sx={{ px: 2, pt: 1 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          {tabs}
          {tab !== 'packs' && <ToggleButtonGroup size="small" exclusive value={tab}
            onChange={(_, value: Tab | null) => { if (value) setTab(value) }} aria-label="Reports filter">
            <ToggleButton value="reports">Active</ToggleButton><ToggleButton value="archive">Archived</ToggleButton>
          </ToggleButtonGroup>}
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

      {move.isError && <Alert severity="error">{move.error.message}</Alert>}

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
        isAdmin={isAdmin(project)}
        onClose={() => setMenu(null)}
        onOpen={(r) => { setOpenId(r.id) }}
        onHistory={(r) => { setOpenId(r.id, 'history') }}
        onDownload={setDownloading}
        onMove={tab === 'reports' && canWrite(project) && rank !== undefined ? delta => {
          if (menu) move.mutate({ id: menu.report.id, position: rank + delta })
        } : undefined}
        canMoveUp={!move.isPending && rank !== undefined && rank > 1}
        canMoveDown={!move.isPending && rank !== undefined && rank < ranks.size}
        onArchived={afterMutation} />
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
