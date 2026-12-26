import { useState, type ReactNode } from 'react'
import {
  Box, Table, TableBody, TableCell, TableContainer, TableHead, TableRow,
  TableSortLabel, alpha,
} from '@mui/material'
import { neon } from '../theme'

/**
 * The table inside an expanded row.
 *
 * Small on purpose: what a row is made of is already loaded and short, so
 * there is no paging, search or column picker here -- headers, borders and
 * sorting. Rows keep the caller's order until a header is clicked, and a
 * third click gives that order back.
 */
export interface SubColumn<T> {
  key: string
  header: string
  render: (row: T) => ReactNode
  /** Makes the column sortable. */
  value?: (row: T) => string | number | null | undefined
  width?: number | string
  align?: 'left' | 'right' | 'center'
  /** Takes the leftover width and cuts long text with an ellipsis. */
  grow?: boolean
}

export function SubTable<T>({ label, rows, columns, rowKey, onRowClick, caption }: {
  /** What the table lists, for a screen reader. */
  label: string
  rows: T[]
  columns: SubColumn<T>[]
  rowKey: (row: T) => string | number
  onRowClick?: (row: T) => void
  /** A line above the headers, inside the border. */
  caption?: ReactNode
}) {
  const [sort, setSort] = useState<{ key: string; dir: 'asc' | 'desc' } | null>(null)
  const by = columns.find((c) => c.key === sort?.key)?.value
  const shown = by && sort
    ? [...rows].sort((a, b) => {
        const x = by(a) ?? '', y = by(b) ?? ''
        const d = typeof x === 'number' && typeof y === 'number'
          ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })
        return sort.dir === 'asc' ? d : -d
      })
    : rows
  const click = (key: string) => setSort((s) =>
    s?.key !== key ? { key, dir: 'asc' } : s.dir === 'asc' ? { key, dir: 'desc' } : null)
  const line = `1px solid ${alpha(neon.purple, 0.18)}`

  return (
    <Box sx={{ border: `1px solid ${alpha(neon.purple, 0.3)}`, borderRadius: 1,
               overflow: 'hidden', backgroundColor: alpha(neon.purple, 0.04) }}>
      {caption && <Box sx={{ px: 1, py: 0.5, borderBottom: line }}>{caption}</Box>}
      <TableContainer>
        <Table size="small" aria-label={label} sx={{
          '& th, & td': { px: 1, py: 0.5, fontSize: 12, borderBottom: line,
                          whiteSpace: 'nowrap' },
          '& th': { fontSize: 10.5, letterSpacing: 0.6, textTransform: 'uppercase',
                    color: neon.muted, backgroundColor: alpha(neon.purple, 0.1) },
          '& tbody tr:nth-of-type(even)': { backgroundColor: alpha(neon.purple, 0.05) },
          '& tbody tr:hover': { backgroundColor: alpha(neon.cyan, 0.09) },
          '& tbody tr:last-of-type td': { borderBottom: 0 },
        }}>
          <TableHead>
            <TableRow>
              {columns.map((c) => (
                <TableCell key={c.key} align={c.align} sx={{ width: c.grow ? '100%' : c.width }}
                  sortDirection={sort?.key === c.key ? sort.dir : false}>
                  {c.value
                    ? <TableSortLabel active={sort?.key === c.key}
                        direction={sort?.key === c.key ? sort.dir : 'asc'}
                        onClick={() => click(c.key)}>{c.header}</TableSortLabel>
                    : c.header}
                </TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {shown.map((r) => (
              <TableRow key={rowKey(r)} onClick={onRowClick && (() => onRowClick(r))}
                sx={{ cursor: onRowClick ? 'pointer' : undefined }}>
                {columns.map((c) => (
                  <TableCell key={c.key} align={c.align} sx={c.grow
                    ? { maxWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }
                    : { width: c.width }}>
                    {c.render(r)}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  )
}
