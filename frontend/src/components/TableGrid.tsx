/**
 * The table itself: headers, rows, cells.
 *
 * TanStack Table does the bookkeeping — which columns are showing, which
 * rows are ticked, how a row is keyed, how a cell's value is derived — and
 * nothing else. Sorting, filtering and paging are deliberately `manual`
 * here, because this component is only ever handed ONE PAGE: in server
 * mode the database has already done all three, and in client mode
 * `lib/tableOps.ts` has, over the whole row set. A table that re-sorted
 * its own page would be ordering a slice and calling it an order.
 *
 * The markup is CSS grid rather than `<table>`, which is what makes a
 * column's `flex`, `width` and `minWidth` mean what they say: a flexing
 * column becomes `minmax(minWidth, flex fr)` and a fixed one a pixel
 * track, so the row stops shrinking at the sum of the minimums and the
 * container scrolls sideways instead of crushing the text.
 *
 * Two things keep a thousand-row page responsive:
 *
 *   - The body is VIRTUALISED (`@tanstack/react-virtual`): only the rows
 *     in view, plus a little overscan, are in the DOM. A page size of
 *     1000 across ten columns is ~30 rows painted, not 1000 — which is
 *     what makes first paint, scroll, ticking a box and re-sorting quick.
 *     Row heights are MEASURED, so density and the expandable master-
 *     detail rows size themselves.
 *
 *   - The grid template, the row height and the cell padding are CSS
 *     custom properties, not values baked into the `sx` object. That
 *     leaves `SHEET` static — Emotion serialises it once per theme,
 *     instead of on every render — and it lets a column resize
 *     be IMPERATIVE: a pointermove writes one custom property on one
 *     element (see `onHandleMove`) rather than re-rendering the grid
 *     sixty times a second. The dragged width is committed to React
 *     state only on release.
 */
import {
  useCallback, useEffect, useMemo, useRef, useState, type MouseEvent,
  type ReactNode,
} from 'react'
import { Box, Checkbox, Tooltip, Typography, alpha } from '@mui/material'
import ArrowUpwardIcon from '@mui/icons-material/ArrowUpward'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ArrowDownwardIcon from '@mui/icons-material/ArrowDownward'
import {
  flexRender, getCoreRowModel, useReactTable,
  type ColumnDef as TanstackColumn, type OnChangeFn,
  type RowSelectionState, type VisibilityState,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { cellValue } from '../lib/tableOps'
import { EMPTY_FILTER, type ColumnDef, type Density, type FilterModel, type RowIdGetter, type SortModel } from '../lib/columns'
import { MAX_WIDTH, MIN_WIDTH } from '../lib/useTableState'
import { neon, glow, themed } from '../theme'
import { TableHeaderMenu } from './TableHeaderMenu'

/** Row height per density, and the padding that goes with it. */
const ROW: Record<Density, { h: number; py: number }> = {
  compact: { h: 34, py: 0.15 },
  standard: { h: 44, py: 0.5 },
  comfortable: { h: 56, py: 0.9 },
}

/** MUI's spacing unit, so a density's `py` can become the pixel value a
 *  CSS custom property needs. */
const SPACING = 8

/** The track a column occupies, and the width below which we scroll.
 *
 *  A dragged width wins over everything, INCLUDING `flex`. A flexing
 *  column that has been given a size is no longer flexing: the whole
 *  point of dragging it was to say how wide it should be, and leaving
 *  it as a fraction would have it spring back the moment a sibling
 *  changed. */
function track(c: ColumnDef, dragged?: number): { css: string; min: number } {
  if (dragged != null) return { css: `${dragged}px`, min: dragged }
  if (c.flex) {
    const min = c.minWidth ?? 80
    return { css: `minmax(${min}px, ${c.flex}fr)`, min }
  }
  const w = c.width ?? c.minWidth ?? 110
  return { css: `${w}px`, min: w }
}

const JUSTIFY = { left: 'flex-start', center: 'center', right: 'flex-end' } as const

/** The checkbox gutter, when there is one. */
const TICK = 42
/** The chevron gutter, when the table expands. */
const CHEV = 30

/** The `grid-template-columns` string and the width below which the row
 *  scrolls sideways, for a given set of shown columns and a lookup for
 *  the width each has been dragged to.
 *
 *  Pure and shared, so the memo that feeds the custom property and the
 *  pointermove that overrides one column mid-drag produce byte-identical
 *  templates — a release then commits the same string the drag was
 *  already showing, with no flicker. */
function templateFor(
  cols: ColumnDef[], widthFor: (field: string) => number | undefined,
  selectable: boolean, expands: boolean,
): { template: string; min: number } {
  const parts = cols.map((c) => track(c, widthFor(c.field)))
  return {
    template: (expands ? `${CHEV}px ` : '')
      + (selectable ? `${TICK}px ` : '')
      + (parts.map((p) => p.css).join(' ') || '1fr'),
    min: (expands ? CHEV : 0) + (selectable ? TICK : 0)
      + parts.reduce((n, p) => n + p.min, 0),
  }
}

export function TableGrid({
  rows, columns, columnVisibility, sort, onSort, density, getRowId,
  selectable, rowSelection, onRowSelectionChange, empty,
  widths = {}, onMove, onWidth, renderDetail, expanded, onExpand,
  filterableFields, filterModel, onFilterChange,
  onRowClick, activeRowId, onRowContextMenu,
}: {
  /** One page of rows. `any` for the same reason MUI's own row type was
   *  `any`: a row is whatever the view's query returned. */
  rows: readonly any[]
  columns: ColumnDef[]
  columnVisibility: VisibilityState
  sort: SortModel
  /** Shift-click asks for an additional sort rather than a replacement. */
  onSort: (field: string, additive: boolean) => void
  density: Density
  getRowId?: RowIdGetter
  selectable: boolean
  rowSelection: RowSelectionState
  onRowSelectionChange: OnChangeFn<RowSelectionState>
  /** Shown in place of the rows when there are none. */
  empty: ReactNode
  /** Widths the operator dragged, by field. */
  widths?: Record<string, number>
  /** Commit one. `null` restores the column's own default. Called on
   *  release, not during the drag -- the drag is tracked imperatively so a
   *  pointermove does not write to storage sixty times a second. */
  /** Supplied when columns can be dragged into another order. */
  onMove?: (moved: string, target: string, after: boolean) => void
  onWidth?: (field: string, px: number | null) => void
  /** Master-detail. Supplying this adds a chevron gutter and renders
   *  the result UNDER the row, spanning every column.
   *
   *  The detail is a sibling of the row rather than a cell inside it,
   *  because a row is one CSS grid and a cell cannot be wider than
   *  its track. It is rendered only while open, and only for the
   *  virtualised rows in view: a table of several hundred rows each
   *  holding a mounted-but-hidden list is how a page stops scrolling. */
  renderDetail?: (row: any) => ReactNode
  /** Which row id is open. One at a time -- a table with twenty
   *  things unfolded is a worse way to read the same data. */
  expanded?: string | null
  onExpand?: (id: string | null) => void
  /** Fields a right-click on the header may offer a filter for. Absent,
   *  or a field not in it, and the header gives no context menu: a
   *  column the API cannot filter on must not promise one. */
  filterableFields?: ReadonlySet<string>
  /** The conditions in force, so the menu can say which are already on. */
  filterModel?: FilterModel
  /** Write them back. The same model the toolbar's panel edits. */
  onFilterChange?: (next: FilterModel) => void
  /** Called when a row is clicked. The caller decides what to do with
   *  it — open a modal, navigate, ... A row with no handler is not
   *  clickable. */
  onRowClick?: (row: any) => void
  activeRowId?: string | null
  /** Right-click on a row. The caller decides whether to open a menu;
   *  the browser's own is suppressed only when this is given. */
  onRowContextMenu?: (row: any, e: MouseEvent<HTMLElement>) => void
}) {
  const byField = useMemo(
    () => new Map(columns.map((c) => [c.field, c])), [columns])

  const tanstackColumns = useMemo<TanstackColumn<any>[]>(
    () => columns.map((c) => ({
      id: c.field,
      // The column's own `valueGetter` decides the value, so sorting,
      // filtering, the search box and the cell all read the same thing.
      accessorFn: (row: any) => cellValue(row as Record<string, unknown>, c, c.field),
      header: c.headerName ?? c.field,
      enableSorting: false,      // ordering happens outside; see the header
      cell: (ctx) => {
        const value = ctx.getValue()
        if (c.renderCell) {
          return c.renderCell({
            value, row: ctx.row.original, field: c.field, id: ctx.row.id,
          })
        }
        return value == null ? '' : String(value)
      },
    })),
    [columns])

  // `incompatible-library` is React Compiler's warning that this hook
  // returns functions it cannot memoize, so it would skip optimising the
  // component. There is no React Compiler in this build — vite.config.ts
  // runs plain @vitejs/plugin-react — so the warning describes a cost
  // nothing here is paying, and it is advice rather than a defect either
  // way: the hook is doing bookkeeping over one page of rows.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    // Cast only to drop `readonly`; the rows are never written to.
    data: rows as any[],
    columns: tanstackColumns,
    state: { columnVisibility, rowSelection },
    onRowSelectionChange,
    enableRowSelection: selectable,
    // The Web table shows a URL group and then its exchanges beneath it,
    // and the group's id IS one of those exchanges. Without a key of the
    // view's choosing the two collide and the parent row disappears.
    getRowId: getRowId
      ? (row: any, index: number) => String(getRowId(row) ?? index)
      : (row: any, index: number) => String((row as { id?: unknown }).id ?? index),
    getCoreRowModel: getCoreRowModel(),
    manualSorting: true,
    manualFiltering: true,
    manualPagination: true,
  })

  // Derived from the visibility model rather than from
  // `table.getVisibleLeafColumns()`, and that is not a style choice:
  // `useReactTable` hands back the SAME instance object on every render,
  // so a memo keyed on `table` would never recompute and the column
  // tracks would keep describing whichever columns were showing when the
  // component first mounted. The rule matches TanStack's — a field with
  // no entry is visible — so this and `row.getVisibleCells()` agree.
  const shownColumns = useMemo(
    () => columns.filter((c) => columnVisibility[c.field] !== false),
    [columns, columnVisibility])

  const expands = !!renderDetail

  // The committed layout: the template and the scroll floor built from
  // the widths that have actually been saved. The live drag does NOT
  // feed this -- it writes the custom property straight to the DOM, so a
  // gesture re-renders nothing (see `onHandleMove`). On release the width
  // is committed, `widths` changes, and this recomputes to the identical
  // string the drag was already showing.
  const base = useMemo(
    () => templateFor(shownColumns, (f) => widths[f], selectable, expands),
    [shownColumns, widths, selectable, expands])

  // The scroll container, and the custom property its rows read for their
  // column tracks. Held on a ref so a drag can set it without a render.
  const scrollRef = useRef<HTMLDivElement>(null)

  // The field whose handle is being dragged, for the handle's own
  // highlight only. It changes twice a gesture -- down and up -- not on
  // every move, so unlike the old live-width state it costs two renders a
  // drag rather than one per frame.
  const [dragField, setDragField] = useState<string | null>(null)
  const drag = useRef<{ field: string; startX: number; startW: number } | null>(null)

  // The column a right-click is asking about, and where the menu anchors.
  // Held here rather than pushed up on every render: the menu is the
  // grid's own instrument, opened from its own header.
  const [menuAt, setMenuAt] = useState<{ field: string; el: HTMLElement } | null>(null)

  // Write one column's live width straight onto the scroll container's
  // custom property, bypassing React. The committed template is applied
  // the ordinary way -- as the `style` of the same element on every
  // render (see the Box below) -- so a drag overrides it between renders
  // and release re-renders with the identical value: the two never fight.
  const applyTemplate = useCallback((tpl: string, min: number) => {
    const el = scrollRef.current
    if (!el) return
    el.style.setProperty('--cols', tpl)
    el.style.setProperty('--tablemin', `${min}px`)
  }, [])

  const onHandleDown = useCallback((e: React.PointerEvent, field: string) => {
    // The handle sits inside a header that sorts on click. Without
    // this, every resize also re-sorts the table.
    e.preventDefault()
    e.stopPropagation()
    const cell = (e.currentTarget as HTMLElement).closest('[role=columnheader]')
    const startW = (cell as HTMLElement | null)?.offsetWidth ?? 110
    drag.current = { field, startX: e.clientX, startW }
    setDragField(field)
    // Capture, so the drag survives the pointer leaving the 6px
    // handle -- which it does immediately, every time.
    ;(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId)
  }, [])

  const onHandleMove = useCallback((e: React.PointerEvent) => {
    const d = drag.current
    if (!d) return
    const w = Math.max(MIN_WIDTH,
                       Math.min(MAX_WIDTH, d.startW + (e.clientX - d.startX)))
    // Imperative, on purpose: write the one column's new track straight
    // onto the scroll container's custom property. No setState, so the
    // thousand rows below do not reconcile while the mouse moves.
    const next = templateFor(
      shownColumns, (f) => (f === d.field ? w : widths[f]), selectable, expands)
    applyTemplate(next.template, next.min)
  }, [shownColumns, widths, selectable, expands, applyTemplate])

  const onHandleUp = useCallback((e: React.PointerEvent) => {
    const d = drag.current
    if (!d) return
    const w = Math.max(MIN_WIDTH,
                       Math.min(MAX_WIDTH, d.startW + (e.clientX - d.startX)))
    drag.current = null
    setDragField(null)
    onWidth?.(d.field, w)
  }, [onWidth])

  // The column being dragged to a new place, and where it would land.
  const moving = useRef<string | null>(null)
  const [dropAt, setDropAt] = useState<{ field: string; after: boolean } | null>(null)
  const landing = (e: React.DragEvent, field: string) => {
    const box = e.currentTarget.getBoundingClientRect()
    return { field, after: e.clientX > box.left + box.width / 2 }
  }
  const dragProps = (field: string) => (onMove ? {
    draggable: dragField === null,
    onDragStart: (e: React.DragEvent) => {
      // The resize strip is inside the header, and its drag is its own.
      if (drag.current) { e.preventDefault(); return }
      moving.current = field
      e.dataTransfer.effectAllowed = 'move'
      // Firefox starts no drag without data.
      e.dataTransfer.setData('text/plain', field)
    },
    onDragOver: (e: React.DragEvent) => {
      if (!moving.current) return
      e.preventDefault()
      const next = landing(e, field)
      setDropAt((was) => (was?.field === next.field && was.after === next.after ? was : next))
    },
    onDrop: (e: React.DragEvent) => {
      e.preventDefault()
      if (moving.current) onMove(moving.current, field, landing(e, field).after)
      moving.current = null
      setDropAt(null)
    },
    onDragEnd: () => { moving.current = null; setDropAt(null) },
    // The same without a mouse: Shift and an arrow on a focused heading.
    tabIndex: 0,
    onKeyDown: (e: React.KeyboardEvent) => {
      const step = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0
      if (!e.shiftKey || !step) return
      const near = shownColumns[shownColumns.findIndex((c) => c.field === field) + step]
      if (near) { e.preventDefault(); onMove(field, near.field, step > 0) }
    },
  } : {})

  const sortIndex = useMemo(() => {
    const m = new Map<string, { dir: 'asc' | 'desc'; place: number }>()
    sort.forEach((s, i) => {
      if (s.sort) m.set(s.field, { dir: s.sort, place: i })
    })
    return m
  }, [sort])

  const { h, py } = ROW[density] ?? ROW.compact
  const bodyRows = table.getRowModel().rows
  const allTicked = selectable && bodyRows.length > 0
    && bodyRows.every((r) => r.getIsSelected())
  const someTicked = selectable && !allTicked && bodyRows.some((r) => r.getIsSelected())

  // The window. Only the rows in view (plus overscan) are rendered;
  // `measureElement` reads each one's real height, so density and an
  // expanded detail row size themselves without being told a number.
  const rowVirtualizer = useVirtualizer({
    count: bodyRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => h + 1,     // + the 1px row border
    // The sticky header shares the scroll container and sits above the
    // list, so the virtualiser's visible-range maths is off by the
    // header's height -- it reads `scrollTop` as if row 0 began at the
    // very top. The row POSITIONS are exact regardless (each sits at its
    // measured offset inside `.tbody`, which the header has already pushed
    // down); only the choice of which rows to keep mounted is shifted, and
    // the overscan is far larger than one header, so no row is ever blank.
    // This is why there is no `scrollMargin` here.
    overscan: 10,
    // The window to assume before the scroll element has been measured:
    // the first client paint, and a server render (which never attaches a
    // ref, so it would otherwise window to nothing and emit an empty
    // table). A real measurement replaces it the moment the element
    // mounts.
    initialRect: { width: 1200, height: 900 },
    getItemKey: useCallback(
      (i: number) => bodyRows[i]?.id ?? i, [bodyRows]),
  })

  // A density change moves every row's baseline height, so the estimates
  // cached from the old density are wrong until each is re-measured.
  // Re-measuring up front avoids a frame of mis-sized, overlapping rows.
  useEffect(() => {
    rowVirtualizer.measure()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [density])

  const virtualRows = rowVirtualizer.getVirtualItems()
  const totalSize = rowVirtualizer.getTotalSize()

  return (
    <Box
      ref={scrollRef}
      sx={SHEET}
      style={{
        // The dynamic half of the sheet, as custom properties so SHEET
        // itself stays static and Emotion serialises it once. `--cols`
        // and `--tablemin` are also written imperatively mid-drag.
        ['--cols' as string]: base.template,
        ['--tablemin' as string]: `${base.min}px`,
        ['--rowh' as string]: `${h}px`,
        ['--cellpy' as string]: `${py * SPACING}px`,
      }}>
      <Box role="table" sx={{ minWidth: 'var(--tablemin)', display: 'flex',
                              flexDirection: 'column' }}>
        {table.getHeaderGroups().map((group) => (
          <div key={group.id} role="row" className="thead">
            {expands && <div className="chev" />}
            {selectable && (
              <div className="tick">
                <Checkbox size="small" checked={allTicked} indeterminate={someTicked}
                  onChange={table.getToggleAllRowsSelectedHandler()}
                  sx={tickSx} />
              </div>
            )}
            {group.headers.map((header) => {
              const col = byField.get(header.column.id)
              if (!col) return null
              const sorted = sortIndex.get(col.field)
              const sortable = col.sortable !== false
              return (
                <div key={header.id} role="columnheader" {...dragProps(col.field)}
                  className={sortable ? 'sortable' : undefined}
                  onClick={sortable ? (e) => onSort(col.field, e.shiftKey) : undefined}
                  onContextMenu={(e) => {
                    // Right-click is a different intent from the sort
                    // click and must not do both.
                    e.preventDefault()
                    if (!filterableFields?.has(col.field)) return
                    setMenuAt({ field: col.field, el: e.currentTarget })
                  }}
                  title={sortable
                    ? 'Click to sort. Drag to move. Right-click to filter this column. '
                      + 'Shift-click to sort by this as well as the '
                      + 'column already sorted.'
                    : filterableFields?.has(col.field)
                      ? 'Right-click to filter this column.'
                      : undefined}
                  style={{ position: 'relative',
                           justifyContent: JUSTIFY[col.headerAlign ?? col.align ?? 'left'],
                           boxShadow: dropAt?.field === col.field
                             ? `inset ${dropAt.after ? -3 : 3}px 0 0 ${neon.pink}` : undefined }}>
                  <span className="head-label">
                    {header.isPlaceholder ? null
                      : flexRender(header.column.columnDef.header, header.getContext())}
                  </span>
                  {/* The grab strip. Six pixels, on the boundary, and
                      it stops the click reaching the header or every
                      resize would also re-sort. Double-click puts the
                      column back to the width its definition asks for,
                      which is the way out of having dragged one to a
                      sliver. */}
                  {onWidth && (
                    <span
                      onPointerDown={(e) => onHandleDown(e, col.field)}
                      onPointerMove={onHandleMove}
                      onPointerUp={onHandleUp}
                      onClick={(e) => e.stopPropagation()}
                      onDoubleClick={(e) => {
                        e.stopPropagation()
                        onWidth(col.field, null)
                      }}
                      title="Drag to resize. Double-click to reset."
                      style={{
                        position: 'absolute', top: 0, right: 0, bottom: 0,
                        width: 6, cursor: 'col-resize', zIndex: 2,
                        touchAction: 'none',
                        background: dragField === col.field
                          ? alpha(neon.pink, 0.8) : 'transparent',
                      }} />
                  )}
                  {sorted && (
                    <span className="sort-mark" style={{ display: 'flex',
                                                         alignItems: 'center',
                                                         marginLeft: 3, flexShrink: 0 }}>
                      {sorted.dir === 'asc'
                        ? <ArrowUpwardIcon sx={arrowSx} />
                        : <ArrowDownwardIcon sx={arrowSx} />}
                      {/* Which column leads, when more than one is sorted. */}
                      {sortIndex.size > 1 && (
                        <span style={{ fontSize: 9, color: neon.pink }}>
                          {sorted.place + 1}
                        </span>
                      )}
                    </span>
                  )}
                </div>
              )
            })}
          </div>
        ))}

        {/* The body is as tall as all the rows would be; each rendered
            row is absolutely positioned at its measured offset. This is
            the virtualiser's own recipe for rows whose heights are not
            known in advance -- density and an open detail both change a
            row's height, so a fixed estimate would drift. */}
        <div className="tbody" style={{ position: 'relative', height: totalSize }}>
          {virtualRows.map((vr) => {
            const row = bodyRows[vr.index]
            if (!row) return null
            const ticked = row.getIsSelected()
            const open = expands && expanded === row.id
            return (
              <div
                key={vr.key}
                data-index={vr.index}
                ref={rowVirtualizer.measureElement}
                style={{
                  position: 'absolute', top: 0, left: 0, width: '100%',
                  transform: `translateY(${vr.start}px)`,
                }}>
                <div role="row" className={ticked || activeRowId === row.id ? 'ticked' : undefined}
                  aria-selected={activeRowId == null ? undefined : activeRowId === row.id}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                  onContextMenu={onRowContextMenu
                    ? (e) => onRowContextMenu(row.original, e) : undefined}
                  style={onRowClick ? { cursor: 'pointer' } : undefined}>
                  {expands && (
                    <div className="chev"
                      onClick={(e) => {
                        // The row itself may open a modal. Expanding is
                        // a different intent and must not do both.
                        e.stopPropagation()
                        onExpand?.(open ? null : row.id)
                      }}>
                      {open
                        ? <ExpandMoreIcon sx={{ fontSize: 16, color: neon.cyan }} />
                        : <ChevronRightIcon sx={{ fontSize: 16, color: neon.muted }} />}
                    </div>
                  )}
                  {selectable && (
                    <div className="tick">
                      <Checkbox size="small" checked={ticked}
                        onChange={row.getToggleSelectedHandler()} sx={tickSx} />
                    </div>
                  )}
                  {row.getVisibleCells().map((cell) => {
                    const col = byField.get(cell.column.id)
                    if (!col) return null
                    const rendered = flexRender(cell.column.columnDef.cell, cell.getContext())
                    return (
                      <div key={cell.id} role="cell"
                        style={{ justifyContent: JUSTIFY[col.align ?? 'left'] }}>
                        {col.renderCell
                          ? <div className="custom">{rendered}</div>
                          : <span className="plain">{rendered}</span>}
                      </div>
                    )
                  })}
                </div>
                {open && (
                  // Spans every column. A row is one CSS grid, so a
                  // cell cannot be wider than its own track -- the
                  // detail has to be its own element to cross them.
                  <div className="detail">{renderDetail?.(row.original)}</div>
                )}
              </div>
            )
          })}
        </div>
      </Box>

      {bodyRows.length === 0 && (
        <Box sx={{ position: 'absolute', inset: 0, top: 36, display: 'grid',
                   placeItems: 'center', pointerEvents: 'none' }}>
          <Box sx={{ pointerEvents: 'auto', textAlign: 'center', px: 3 }}>{empty}</Box>
        </Box>
      )}

      {menuAt && (
        <TableHeaderMenu
          open anchorEl={menuAt.el} onClose={() => setMenuAt(null)}
          column={byField.get(menuAt.field) ?? null}
          model={filterModel ?? EMPTY_FILTER}
          onFilter={(next) => onFilterChange?.(next)} />
      )}
    </Box>
  )
}

const tickSx = themed(() => ({
  p: 0.3, color: alpha(neon.muted, 0.7),
  '&.Mui-checked, &.MuiCheckbox-indeterminate': { color: neon.cyan },
} as const))

const arrowSx = themed(() => ({ fontSize: 13, color: neon.pink } as const))

/** Every row and cell rule lives on the one container, and the rows and
 *  cells themselves are plain divs. The body is virtualised, so only the
 *  rows in view are mounted; even so, a render must not pay to re-describe
 *  the table. The grid template, row height and cell padding are custom
 *  properties set on the container (`--cols`, `--rowh`, `--cellpy`), which
 *  leaves this object static -- Emotion serialises it once rather than on
 *  every render, and a drag can rewrite `--cols` on the DOM without one. */
const SHEET = themed(() => ({
  height: '100%', overflow: 'auto', position: 'relative',
  fontFamily: `'Share Tech Mono', monospace`, color: neon.text,

  '& [role="row"]': {
    display: 'grid', gridTemplateColumns: 'var(--cols)',
  },
  '& [role="cell"], & [role="columnheader"]': {
    display: 'flex', alignItems: 'center', minWidth: 0, overflow: 'hidden',
    // One line, always. `overflow: hidden` says the cell clips, and
    // a wrapping cell does not clip -- it GROWS, taking the row and
    // every row beside it with it. `minHeight` on the row is a
    // floor, not a height, so one long hostname in a flex column
    // silently made every row in the table two lines tall.
    //
    // A cell that genuinely wants several lines sets its own
    // `whiteSpace`; the expanded detail is not a cell at all and is
    // styled by `.detail` below, so it is unaffected.
    whiteSpace: 'nowrap',
    px: 1.25, py: 'var(--cellpy)', fontSize: 12.5,
  },
  '& .tick': { display: 'flex', alignItems: 'center', justifyContent: 'center' },
  // The chevron gutter. `cursor: pointer` only on the body ones --
  // the header carries an empty cell purely to keep the columns
  // aligned, and a pointer over it promises something it has not.
  '& .chev': {
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    minWidth: 0, overflow: 'hidden',
  },
  '& .tbody .chev': { cursor: 'pointer' },
  '& .tbody .chev:hover': { backgroundColor: alpha(neon.cyan, 0.12) },
  // The detail, under its row and across the whole width. NOT a
  // grid child: it sits beneath the row grid, so none of the column
  // rules apply to it.
  '& .detail': {
    borderBottom: `1px solid ${alpha(neon.purple, 0.25)}`,
    backgroundColor: alpha(neon.bgDeep, 0.45),
    px: 1.25, py: 0.75,
  },

  '& .thead': {
    position: 'sticky', top: 0, zIndex: 3,
    backgroundColor: neon.bgDeep,
    borderBottom: `1px solid ${alpha(neon.cyan, 0.45)}`,
  },
  '& [role="columnheader"]': { minHeight: 36, userSelect: 'none' },
  '& [role="columnheader"].sortable': { cursor: 'pointer' },
  '& [role="columnheader"].sortable:hover': {
    backgroundColor: alpha(neon.cyan, 0.07),
  },
  '& .head-label': {
    fontFamily: `'Orbitron', sans-serif`, fontSize: 11, fontWeight: 700,
    letterSpacing: '0.14em', textTransform: 'uppercase',
    color: neon.cyan, textShadow: glow(neon.cyan, 0.55),
    overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
  },

  '& .tbody [role="row"]': {
    minHeight: 'var(--rowh)',
    borderBottom: `1px solid ${alpha(neon.purple, 0.12)}`,
  },
  '& .tbody [role="row"]:hover': { backgroundColor: alpha(neon.pink, 0.09) },
  '& .tbody [role="row"].ticked': { backgroundColor: alpha(neon.cyan, 0.12) },
  '& .tbody [role="row"].ticked:hover': { backgroundColor: alpha(neon.cyan, 0.12) },

  // A view's own markup gets a flex box with `minWidth: 0` around it so
  // that whatever ellipsis it set up actually has somewhere to clip.
  //
  // `position: relative` is what lets that markup anchor something to
  // the CELL's edge. Without it the nearest containing block is `.custom`
  // -- sized to its content because the cell centres it (the fix for
  // giving `.custom` the cell's width is a rule here too) -- so a cell that
  // wants a quiet trailing note (the WAF marker beside a hostname) would
  // land that note at the end of its own text, a different pixel on every
  // row, instead of on one edge. A cell's own absolute child is written
  // against its own padding box either way, so this changes nothing for
  // markup that does not position anything.
  //
  // `flex: 1` is the width fix: the cell centres its children, so this
  // wrapper would otherwise be only as wide as the view's markup, and
  // every `width: 100%` inside it would resolve against that instead of
  // the column.
  '& .custom': {
    display: 'flex', alignItems: 'center', minWidth: 0,
    maxWidth: '100%', overflow: 'hidden', position: 'relative', flex: 1,
  },
  '& .plain': {
    overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
  },
} as const))

/** The plain "nothing here" message, for a table with no filter on it. */
export function EmptyRows({ note }: { note?: string }) {
  return (
    <Tooltip title={note ?? ''} disableHoverListener={!note}>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
                        letterSpacing: '0.18em', textTransform: 'uppercase',
                        color: alpha(neon.muted, 0.8) }}>
        no rows
      </Typography>
    </Tooltip>
  )
}
