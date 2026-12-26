import {
  useCallback, useEffect, useMemo, useState, type MouseEvent, type ReactNode,
} from 'react'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions,
  DialogContent, DialogTitle, Paper, Skeleton, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import EditIcon from '@mui/icons-material/EditOutlined'
import RestartAltIcon from '@mui/icons-material/RestartAlt'
import type { RowSelectionState } from '@tanstack/react-table'
import { useQueryClient } from '@tanstack/react-query'
import { api, type EntityKind } from '../lib/api'
import { fate, sayTrashed, useRetention } from '../lib/trash'
import { LABELS } from '../lib/entities'
import { useTableState } from '../lib/useTableState'
import { cellValue, filterRows, pageOf, sortRows } from '../lib/tableOps'
import {
  armedItems, nextSort,
  type ColumnDef, type FilterModel, type RowIdGetter,
} from '../lib/columns'
import { TableFooter } from './TableFooter'
import type { ExportTable } from '../lib/tableExport'
import { TableToolbar } from './TableToolbar'
import { EmptyRows, TableGrid } from './TableGrid'
import { moveColumn, orderColumns } from '../lib/columnOrder'
import type { ServerTable } from '../lib/useServerTable'
import { EntityDialog } from './EntityDialog'
import { neon, glow } from '../theme'

/** A stable empty list, so a table with nothing ticked does not hand its
 *  view a new array on every render and restart whatever that triggers. */
const NO_IDS: number[] = []
const NO_ROWS: readonly never[] = []

/** One field, escaped for CSV — and defused.
 *
 *  A cell beginning `=`, `+`, `-` or `@` is a formula to Excel and to
 *  Sheets, and these tables carry attacker-controlled text: a page title,
 *  a banner, a URL scraped off a host under test. Exporting one unquoted
 *  turns "download the findings" into running whatever the target wrote. */
export function DataTable({
  rows: result, columns, loading, error, initialSort, hiddenColumns, note,
  kind, project, canWrite = false, extraActions, tableId, server, getRowId,
  renderDetail, expanded, onExpand,
  onSelectionChange, onRowClick, activeRowId, onRowContextMenu, exportAll, exportTable, siteWideExport,
  selectable,
}: {
  /** The rows belong to no project; see ExportMenu. */
  siteWideExport?: boolean
  /** For a table whose rows are not flat records, such as a tree: what to
   *  export, in full, in place of the columns. */
  exportTable?: (matching: <T>(records: T[]) => T[]) => Promise<ExportTable>
  /** Every row behind this table, when `rows` is only part of it: one page
   *  of a server table, or a list the API caps. In server mode it applies
   *  the server query itself; otherwise the table's filters are applied here. */
  exportAll?: () => Promise<any[]>
  /** `any` because a row is whatever the view's query returned; this is
   *  what `GridRowsProp` defaulted to and the views rely on it. */
  rows: readonly any[]
  columns: ColumnDef[]
  loading?: boolean
  error?: Error | null
  initialSort?: { field: string; sort: 'asc' | 'desc' }
  hiddenColumns?: Record<string, boolean>
  note?: string
  /** Enables add / bulk-edit / delete when given alongside a project. */
  kind?: EntityKind
  project?: string | null
  canWrite?: boolean
  extraActions?: ReactNode
  /** Identity for remembering sort/filter/columns. Defaults to `kind`;
   *  a view without a kind (Web, Projects) must pass its own. Changing
   *  one orphans every user's saved state for that table. */
  tableId?: string
  /** How to key a row, when `id` is not unique across the rows given.
   *  The Web table shows a URL group and then its exchanges beneath it;
   *  the group's id IS one of those exchanges, so without this the table
   *  sees a duplicate key and the parent row disappears. */
  getRowId?: RowIdGetter
  /** Master-detail. Supplying this adds a chevron gutter, and the
   *  result is rendered UNDER the row across every column.
   *
   *  The grid did not do this for a long time; the two Vulns rollups are what made it worth having, because
   *  "the same style table" and "expands" were both the requirement
   *  and a hand-rolled list beside the real tables is neither. */
  renderDetail?: (row: any) => ReactNode
  /** The open row's id, and how to change it. Held by the caller so
   *  the table stays stateless about it -- the caller is what knows
   *  when a refetch has made the open row disappear. */
  expanded?: string | null
  onExpand?: (id: string | null) => void
  /** Supplied when the database does the paging, sorting and searching.
   *  `rows` is then ONE PAGE, not the whole table. Filtering a large
   *  table in the browser is slow and wrong, because a search would only
   *  ever see whatever subset had been fetched. */
  server?: ServerTable
  /** Mirror of the selection, for a view that acts on it. */
  onSelectionChange?: (ids: number[]) => void
  /** Tick boxes for a view with its own actions; `kind` brings them anyway. */
  selectable?: boolean
  /** Called when a row is clicked. The caller decides what to do with
   *  it — open a modal, navigate, ... A row with no handler is not
   *  clickable. */
  onRowClick?: (row: any) => void
  /** Highlight the row being inspected in a separate pane. */
  activeRowId?: string | null
  /** Right-click on a row, e.g. for a per-row menu. */
  onRowContextMenu?: (row: any, e: MouseEvent<HTMLElement>) => void
}) {
  const qc = useQueryClient()
  const rows = loading ? NO_ROWS : result

  // Sort, filters, the search box, column visibility, page size and
  // density survive a reload. See lib/useTableState.
  const view = useTableState(tableId ?? kind ?? 'table', columns, {
    sort: initialSort ? [initialSort] : [],
    columns: hiddenColumns,
  })

  // Selection is a map of row key to ticked, owned here so that it
  // survives paging and so that the clears which follow a delete or a
  // bulk edit are seen by the view watching it. The keys are whatever
  // `getRowId` produces; the ids handed out are the entity's own `id`,
  // resolved against the rows we hold.
  const [selection, setSelection] = useState<RowSelectionState>({})

  // Master-detail expansion is UNCONTROLLED unless a caller drives it. The
  // common case -- and the only one in the app -- supplies `renderDetail`
  // alone and expects the chevron to open the row, which is what the prop's
  // documentation promises. Without this fallback the chevron's `onExpand`
  // was undefined and `expanded` was always null, so clicking it did
  // nothing (the Lineage page's walkable detail never opened). A
  // controlled caller that passes both `expanded` and `onExpand` still wins.
  const [ownExpanded, setOwnExpanded] = useState<string | null>(null)
  const effExpanded = onExpand ? (expanded ?? null) : ownExpanded
  const effOnExpand = onExpand ?? setOwnExpanded

  // A column the API cannot filter on must not be offered in the panel;
  // the alternative is a filter that comes back as a 400 and looks like
  // the table is broken. Marking it unfilterable also keeps it out of
  // the search box, which is how Credentials keeps secrets out of it.
  const allowed = useMemo(() => {
    const ok = server?.filterable
    if (!ok) return columns
    const allow = new Set(ok)
    return columns.map((c) =>
      allow.has(c.field) ? c : { ...c, filterable: false })
  }, [columns, server?.filterable])
  // In the order the user dragged them into: the grid, the column picker
  // and an export all follow it.
  const shownColumns = useMemo(
    () => orderColumns(allowed, view.order), [allowed, view.order])
  const moveTo = (moved: string, target: string, after: boolean) => view.setOrder(
    moveColumn(shownColumns.map((c) => c.field), moved, target, after))

  const [clientPage, setClientPage] = useState(0)
  const [clientSize, setClientSize] = useState(view.pagination.pageSize || 100)
  // The search box in client mode. The model holds the terms split
  // apart, which cannot round-trip what was typed — "acme " would come
  // back as "acme" and eat the space as it was typed — so the string
  // lives here and the terms are derived from it.
  const [clientSearch, setClientSearch] = useState(
    () => (view.filter.quickFilterValues ?? []).join(' '))

  // Paging is ours in both modes. In server mode the database has
  // already filtered, ordered and sliced; in client mode `tableOps` does
  // all three over the WHOLE row set, because ordering a page is not
  // ordering the table and filtering one would leave the footer counting
  // something else.
  const shown = useMemo(() => {
    if (server) return { rows, page: server.query.page, total: server.total }
    const matched = filterRows(rows as Record<string, unknown>[], view.filter, columns)
    const ordered = sortRows(matched, view.sort, columns)
    const cut = pageOf(ordered, clientPage, clientSize)
    return { rows: cut.rows as readonly any[], page: cut.page, total: ordered.length }
    // `server.query.page` and `server.total` used to be listed here too.
    // They are already covered by `server`, which useServerTable rebuilds
    // on every render, so naming the fields as well said nothing extra.
  }, [server, rows, columns, view.filter, view.sort, clientPage, clientSize])

  const [dialog, setDialog] = useState<'create' | 'bulk' | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [opErr, setOpErr] = useState<string | null>(null)

  const keyOf = useCallback(
    (row: any) => String(getRowId ? getRowId(row) : (row as { id?: unknown })?.id),
    [getRowId])

  const ids = useMemo(() => {
    const picked = Object.keys(selection).filter((k) => selection[k])
    if (!picked.length) return NO_IDS
    const want = new Set(picked)
    // Resolved against the rows we hold rather than carried as keys:
    // every caller wants a concrete list of entity ids to delete or
    // edit, and a key is not one. Rows that have since gone drop out,
    // which is the right answer — they cannot be edited either.
    return rows
      .filter((r) => want.has(keyOf(r)))
      .map((r) => Number((r as { id?: unknown }).id))
      .filter((n) => Number.isFinite(n))
  }, [selection, rows, keyOf])

  useEffect(() => { onSelectionChange?.(ids) }, [ids, onSelectionChange])

  // Which model is actually in force. Reading the client one while the
  // server is doing the filtering is how the Web table ended up unable
  // to say it was filtered: `view.filter` is never written in server
  // mode, so the chip could not fire however many conditions were on.
  const filterModel: FilterModel = server ? server.filterModel : view.filter
  const filtering = server ? server.dirty : view.hiding

  const setFilterModel = (next: FilterModel) => {
    if (server) { server.setFilterModel(next); return }
    view.setFilter(next)
    setClientPage(0)      // a different result set has a different page 7
  }

  const setSearch = (next: string) => {
    if (server) { server.setTyped(next); return }
    setClientSearch(next)
    view.setFilter({
      ...view.filter,
      quickFilterValues: next.trim() ? next.trim().split(/\s+/) : [],
    })
    setClientPage(0)
  }

  const onSort = (field: string, additive: boolean) => {
    const first = columns.find(c => c.field === field)?.firstSort
    if (server) {
      // The API orders on one column, so a shift-click cannot mean a
      // second one here. See useServerTable.setSortModel.
      server.setSortModel(nextSort(server.sortModel, field, false, first))
      return
    }
    view.setSort(nextSort(view.sort, field, additive, first))
    setClientPage(0)
  }

  const resetView = () => {
    view.reset()
    setClientSearch('')
    setClientPage(0)
    // In server mode the conditions and the search live on the query,
    // not in the view state, so clearing only the latter would leave a
    // table insisting it was unfiltered while the database filtered it.
    server?.reset()
  }

  const getExport = async (): Promise<ExportTable> => {
    if (exportTable) {
      return exportTable(<T,>(records: T[]) =>
        filterRows(records as Record<string, unknown>[], view.filter, columns) as T[])
    }
    const cols = shownColumns.filter((c) => view.columns[c.field] !== false)
    let all: readonly any[] = exportAll ? await exportAll() : rows
    // Every match, not the page on screen.
    if (!server) all = sortRows(filterRows(all as Record<string, unknown>[], view.filter, columns), view.sort, columns)
    return {
      title: tableId ?? kind ?? 'table',
      columns: cols.map((c) => c.headerName || c.field),
      rows: all.map((r) => cols.map((c) => String(cellValue(r as Record<string, unknown>, c, c.field) ?? ''))),
    }
  }

  // Creating needs a single project to create *into*; "All projects" is
  // ambiguous, so the button is offered only when one is selected.
  const editable = !!kind && canWrite
  const canCreate = editable && !!project && kind !== 'pocs'

  //: Only these go to the trash; the other kinds are deleted for good.
  const trashes = kind === 'targets' || kind === 'vulns'
  const retention = useRetention(project, confirm && trashes)

  const doDelete = async () => {
    if (!kind) return
    setBusy(true); setOpErr(null)
    try {
      const r = await api.bulkDelete(kind, ids)
      if (r.changed && trashes) {
        const what = `${r.changed} ${LABELS[kind].toLowerCase()}${r.changed > 1 ? 's' : ''}`
        // Shared targets are only taken out of this project: nothing to undo.
        if (r.trash_ids.length || r.permanent) sayTrashed(what, project ?? null, r.trash_ids)
      }
      if (r.errors.length) setOpErr(`${r.changed} deleted, ${r.skipped} skipped — ${r.errors.join('; ')}`)
      else setConfirm(false)
      setSelection({})
      await qc.invalidateQueries()
    } catch (e) {
      setOpErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const btn = (c: string) => ({
    color: c, borderColor: alpha(c, 0.5), fontSize: 11, py: 0.3,
    '&:hover': { borderColor: c, boxShadow: `0 0 10px ${alpha(c, 0.35)}` },
  })

  // What the server side has on, in the same words the client side uses.
  // `view.summary` covers nothing in this mode, because none of it is
  // written there.
  const serverConditions = server ? armedItems(server.filterModel).length : 0
  const serverSummary = server
    ? [server.query.q ? `search “${server.query.q}”` : '',
       serverConditions
         ? `${serverConditions} filter${serverConditions > 1 ? 's' : ''}` : '']
      .filter(Boolean).join(' · ')
    : ''
  const summary = [view.summary, serverSummary].filter(Boolean).join(' · ')
  const dirty = view.dirty || filtering

  return (
    <Paper elevation={0} sx={{
      // `flex: 1` is what sizes this inside the app shell, which is a
      // flex column. `height: '100%'` is the fallback for every
      // caller that is NOT one -- a plain block parent ignores
      // `flex`, the Paper then sizes to its content, `overflow:
      // hidden` clips instead of scrolling, and the rows below the
      // fold become unreachable. That is the bug the Subdomain
      // Takeovers tab shipped with.
      //
      // The two do not fight: in a flex container `flex: 1` sets
      // `flex-basis: 0%`, which wins over `height` on the main axis,
      // so this changes nothing for the callers that were already
      // right. In a block parent with a definite height -- which any
      // flex item with `flex: 1` has -- the percentage resolves and
      // the table scrolls. In a parent with no definite height it
      // falls back to `auto`, exactly as before.
      //
      // Checked by frontend/test/table.scroll.check.mjs, because a
      // table that cannot reach its own last row is not a thing to
      // rediscover a third time.
      flex: 1, minHeight: 0, height: '100%',
      m: { xs: 1, sm: 1.5 }, overflow: 'hidden',
      display: 'flex', flexDirection: 'column',
      backgroundColor: alpha(neon.paper, 0.72), backdropFilter: 'blur(6px)',
      border: `1px solid ${alpha(neon.pink, 0.34)}`,
      boxShadow: `0 0 26px ${alpha(neon.pink, 0.12)}, inset 0 0 50px ${alpha(neon.purple, 0.07)}`,
      position: 'relative',
    }}>
      <TableToolbar
        columns={shownColumns}
        filter={filterModel}
        onFilter={setFilterModel}
        search={server ? server.typed : clientSearch}
        onSearch={setSearch}
        searchNote={server
          ? 'Searched and filtered in the database, over every row — not '
            + 'over the page on screen.'
          : undefined}
        columnVisibility={view.columns}
        onColumnVisibility={view.setColumns}
        density={view.density}
        onDensity={view.setDensity}
        siteWideExport={siteWideExport}
        getExport={loading || (error && !rows.length) || (server && !exportAll) ? undefined : getExport}
        serverSide={!!server}
        actions={
          <>
            {canCreate && (
              <Button size="small" variant="outlined" startIcon={<AddIcon />}
                onClick={() => setDialog('create')} sx={btn(neon.green)}>
                Add
              </Button>
            )}
            {editable && (
              <>
                <Button size="small" variant="outlined" startIcon={<EditIcon />}
                  disabled={!ids.length} onClick={() => setDialog('bulk')} sx={btn(neon.cyan)}>
                  Edit{ids.length ? ` (${ids.length})` : ''}
                </Button>
                <Button size="small" variant="outlined" startIcon={<DeleteIcon />}
                  disabled={!ids.length} onClick={() => { setOpErr(null); setConfirm(true) }}
                  sx={btn(neon.red)}>
                  Delete{ids.length ? ` (${ids.length})` : ''}
                </Button>
              </>
            )}
            {extraActions}
          </>
        }
        status={
          <>
            {/* A remembered filter that hides rows must announce itself.
                Without this, someone returns to a table they filtered
                last week, sees four rows, and concludes the import
                broke. The conditions themselves are chipped below. */}
            {dirty && (
              <Tooltip title={`Remembered from last time: ${summary}. Click to clear.`}>
                <Chip size="small" clickable onDelete={resetView}
                  deleteIcon={<RestartAltIcon sx={{ fontSize: 15 }} />}
                  onClick={resetView}
                  label={filtering
                    ? `filtered · ${shown.total.toLocaleString()} of these`
                    : 'view saved'}
                  sx={{
                    height: 21, fontSize: 10, letterSpacing: '0.06em',
                    bgcolor: alpha(filtering ? neon.yellow : neon.muted, 0.16),
                    color: filtering ? neon.yellow : neon.muted,
                    border: `1px solid ${alpha(filtering ? neon.yellow : neon.muted, 0.5)}`,
                    '& .MuiChip-deleteIcon': {
                      color: 'inherit', '&:hover': { color: neon.pink } },
                  }} />
              </Tooltip>
            )}
            {note && (
              <Typography sx={{
                fontSize: 10, letterSpacing: '0.16em', textTransform: 'uppercase',
                fontFamily: `'Orbitron', sans-serif`, color: neon.yellow,
                textShadow: glow(neon.yellow, 0.5),
              }}>{note}</Typography>
            )}
          </>
        }
      />

      {error && <Alert severity="error" variant="outlined" sx={{ mx: 1, my: 0.5 }}>
        {error.message}
      </Alert>}

      <Box sx={{ flex: 1, minHeight: 0 }}>
        <TableGrid
          rows={shown.rows}
          columns={shownColumns}
          columnVisibility={view.columns}
          sort={server ? server.sortModel : view.sort}
          onSort={onSort}
          density={view.density}
          getRowId={getRowId}
          selectable={selectable || editable}
          rowSelection={selection}
          onRowSelectionChange={setSelection}
          widths={view.widths}
          onWidth={view.setWidth}
          onMove={moveTo}
          renderDetail={renderDetail}
          expanded={effExpanded}
          onExpand={effOnExpand}
          onRowClick={onRowClick}
          activeRowId={activeRowId}
          onRowContextMenu={onRowContextMenu}
          filterableFields={new Set(shownColumns.filter((c) => c.filterable !== false).map((c) => c.field))}
          filterModel={filterModel}
          onFilterChange={setFilterModel}
          empty={loading ? (
            <Stack role="status" spacing={1} sx={{ width: 'min(60vw, 320px)' }}>
              <Typography sx={{ fontSize: 12.5, color: neon.muted }}>Loading rows…</Typography>
              <Skeleton animation={false} variant="rounded" height={18} />
              <Skeleton animation={false} variant="rounded" height={18} />
            </Stack>
          ) : error ? null : filtering
            ? (
              <Stack spacing={1} sx={{
                alignItems: "center"
              }}>
                <Typography sx={{ fontSize: 12.5, color: neon.yellow }}>
                  No rows match the {armedItems(filterModel).length || 'current'} filter
                  {armedItems(filterModel).length === 1 ? '' : 's'} on this table.
                </Typography>
                <Button size="small" onClick={resetView}
                  sx={{ color: neon.cyan, fontSize: 11 }}>
                  Clear them
                </Button>
              </Stack>
            )
            : <EmptyRows />} />
      </Box>

      <TableFooter
        page={server ? server.query.page : shown.page}
        pageSize={server ? server.query.pageSize : clientSize}
        total={shown.total}
        loading={loading}
        note={server ? 'paged in the database' : undefined}
        onPage={server ? server.setPage : setClientPage}
        onPageSize={(n) => {
          if (server) server.setPageSize(n)
          else { setClientSize(n); setClientPage(0) }
        }} />

      {dialog && kind && (
        <EntityDialog kind={kind} project={project ?? ''} mode={dialog}
          ids={ids} onClose={() => { setDialog(null); setSelection({}) }} />
      )}

      <Dialog open={confirm} onClose={() => setConfirm(false)} maxWidth="xs" fullWidth
        slotProps={{ paper: { sx: {
          backgroundColor: alpha(neon.paper, 0.97), backgroundImage: 'none',
          border: `1px solid ${alpha(neon.red, 0.5)}`,
        } } }}>
        <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 13,
                           letterSpacing: '0.14em', color: neon.red }}>
          DELETE {ids.length} {kind ? LABELS[kind].toUpperCase() : ''}{ids.length > 1 ? 'S' : ''}
        </DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13, color: neon.text }}>
            {trashes ? fate(retention.data, ids.length > 1) : 'This can\'t be undone.'}
            {kind === 'targets' && ' A target takes its services, vulnerabilities, PoCs and everything '
              + 'else recorded on it along. One that another project shares is only taken out of this one.'}
          </Typography>
          {opErr && <Alert severity="warning" variant="outlined"
                           sx={{ mt: 2, fontSize: 12.5 }}>{opErr}</Alert>}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setConfirm(false)} sx={{ color: neon.muted }}>Cancel</Button>
          <Button onClick={doDelete} disabled={busy} variant="outlined" sx={btn(neon.red)}>
            {busy ? '…' : 'Delete'}
          </Button>
        </DialogActions>
      </Dialog>
    </Paper>
  );
}
