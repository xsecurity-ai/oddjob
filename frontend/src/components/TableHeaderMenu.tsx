/**
 * Right-click on a column header.
 *
 * The filter panel in the toolbar is the full instrument — every column,
 * every operator, AND/OR joins — but it starts from nothing: you open it
 * and then find your column in a dropdown. "I want THIS column to be only
 * 500s" deserves a shorter path than that, and right-clicking the header
 * of the column is where that intent already lives.
 *
 * So this menu does one thing well: it pre-fills a condition for the
 * column under the cursor and hands it to the same `FilterModel` the panel
 * edits. Whatever is chosen here shows up as a chip in the toolbar, can be
 * refined or removed there, and survives a reload exactly like any other
 * condition — because it IS one of those, written through the same model.
 */
import { useEffect, useMemo, useState } from 'react'
import {
  Box, Button, Checkbox, Menu, MenuItem, Stack, TextField, Typography, alpha,
} from '@mui/material'
import FilterListIcon from '@mui/icons-material/FilterList'
import {
  armedItems, operatorsFor, withFieldCondition,
  type ColumnDef, type FilterModel, type Operator, type ValueOption,
} from '../lib/columns'
import { neon } from '../theme'

function optionsOf(col: ColumnDef): ValueOption[] {
  // A yes/no column: offer the two answers rather than a text box, where
  // "false" typed as a string also matched empty cells.
  if (!col.valueOptions?.length && col.type === 'boolean') {
    return [{ value: true, label: 'true' }, { value: false, label: 'false' }]
  }
  return (col.valueOptions ?? []).map((o) =>
    (typeof o === 'object' && o !== null && 'value' in o)
      ? o as ValueOption
      : { value: o, label: String(o) })
}

/** Picking an operator that needs a value used to add the condition
 *  with NO value and close the menu: nothing filtered, nothing was
 *  shown, and the choice simply vanished. It now asks for the value
 *  here -- a checklist when the column's values are known, a text box
 *  when they are not -- and only applies once there is one. */
export function TableHeaderMenu({
  open, anchorEl, onClose, column, model, onFilter,
}: {
  open: boolean
  anchorEl: HTMLElement | null
  onClose: () => void
  /** The column under the cursor. `null` closes nothing — the menu is
   *  only ever opened for a real column. */
  column: ColumnDef | null
  model: FilterModel
  onFilter: (next: FilterModel) => void
}) {
  const [op, setOp] = useState<Operator | null>(null)
  const [picked, setPicked] = useState<unknown[]>([])
  const [text, setText] = useState('')
  const [find, setFind] = useState('')

  useEffect(() => { if (!open) { setOp(null); setPicked([]); setText(''); setFind('') } }, [open])

  const choices = useMemo(() => (column ? optionsOf(column) : []), [column])
  if (!column) return null

  const ops = operatorsFor(column)
  const existing = armedItems(model).find((i) => i.field === column.field)
  const name = column.headerName || column.field
  // "is any of" on a boolean column would reach the backend's boolean
  // branch, which negates anything it does not know. One value only there.
  const multiOk = choices.length > 0 && choices.every((c) => typeof c.value === 'string')
  const single = op?.value === 'not' || !multiOk

  const choose = (o: Operator) => {
    if (!o.needsValue) {
      onFilter(withFieldCondition(model, column.field, o.value))
      onClose()
      return
    }
    // Start from what is already set on this column, if anything.
    const cur = existing?.value
    const curList = Array.isArray(cur) ? cur : (cur === undefined || cur === null || cur === '' ? [] : [cur])
    setPicked(choices.length ? curList.filter((v) => choices.some((c) => c.value === v)) : [])
    setText(curList.map(String).join(', '))
    setOp(o)
  }

  const apply = () => {
    if (!op) return
    let operator = op.value
    let value: unknown
    if (choices.length) {
      if (!picked.length) return
      if (op.value === 'not') value = picked[0]
      else if (picked.length === 1) { operator = 'is'; value = picked[0] }
      else { operator = 'isAnyOf'; value = picked }
    } else {
      const parts = text.split(',').map((t) => t.trim()).filter(Boolean)
      if (!parts.length) return
      value = op.list ? parts : text.trim()
      if (column.type === 'number' && !op.list) value = Number(text.trim())
    }
    onFilter(withFieldCondition(model, column.field, operator, value))
    onClose()
  }

  const toggle = (v: unknown) => setPicked((cur) =>
    single ? [v] : (cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]))

  const shown = choices.filter((c) =>
    !find.trim() || c.label.toLowerCase().includes(find.trim().toLowerCase()))

  return (
    <Menu open={open} anchorEl={anchorEl} onClose={onClose}
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.cyan, 0.4)}`,
        boxShadow: `0 0 20px ${alpha(neon.cyan, 0.15)}`,
        minWidth: 230, p: 0.5,
      } } }}>
      <Typography sx={{ px: 1.5, py: 0.9, fontSize: 10.5, letterSpacing: '0.14em',
                       textTransform: 'uppercase', color: neon.cyan,
                       fontFamily: `'Orbitron', sans-serif` }}>
        Filter {name}{op ? ` · ${op.label}` : ''}
      </Typography>
      {!op && ops.map((o) => (
        <MenuItem key={o.value} onClick={() => choose(o)}
          sx={{ fontSize: 12.5, color: neon.text, py: 0.5 }}>
          {o.label}{o.needsValue ? ' …' : ''}
        </MenuItem>
      ))}
      {!op && (
        <MenuItem onClick={() => {
          onFilter({ ...model, items: (model.items ?? [])
            .filter((i) => i.field !== column.field) })
          onClose()
        }}
          disabled={!existing}
          sx={{ fontSize: 12.5, color: existing ? neon.pink : alpha(neon.muted, 0.6), py: 0.5 }}>
          <FilterListIcon sx={{ fontSize: 14, mr: 1 }} />
          Remove filter on {name}
        </MenuItem>
      )}
      {op && (
        // Keystrokes inside a Menu move focus between items by their
        // first letter; stop them here so typing in the boxes works.
        <Box sx={{ px: 1, pb: 0.5, width: 260 }} onKeyDown={(e) => {
          e.stopPropagation()
          if (e.key === 'Enter') apply()
        }}>
          {choices.length > 0 ? (
            <>
              {choices.length > 8 && (
                <TextField size="small" autoFocus fullWidth placeholder="find…"
                  value={find} onChange={(e) => setFind(e.target.value)}
                  sx={{ mb: 0.5, '& input': { py: 0.5, fontSize: 12 } }} />
              )}
              <Box sx={{ maxHeight: 260, overflowY: 'auto' }}>
                {shown.map((c) => (
                  <Stack key={String(c.value)} direction="row" onClick={() => toggle(c.value)}
                    sx={{ alignItems: 'center', cursor: 'pointer', borderRadius: 1,
                          '&:hover': { backgroundColor: alpha(neon.cyan, 0.08) } }}>
                    <Checkbox size="small" checked={picked.includes(c.value)}
                      sx={{ p: 0.4, color: alpha(neon.muted, 0.7) }} />
                    <Typography sx={{ fontSize: 12.5, color: neon.text,
                                      fontFamily: `'Share Tech Mono', monospace` }}>
                      {c.label}
                    </Typography>
                  </Stack>
                ))}
                {!shown.length && (
                  <Typography sx={{ fontSize: 12, color: neon.muted, p: 1 }}>
                    no matching values
                  </Typography>
                )}
              </Box>
            </>
          ) : (
            <TextField size="small" autoFocus fullWidth value={text}
              placeholder={op.list ? 'a, b, c' : 'value'}
              type={column.type === 'number' && !op.list ? 'number' : 'text'}
              onChange={(e) => setText(e.target.value)}
              sx={{ '& input': { py: 0.6, fontSize: 12.5 } }} />
          )}
          <Stack direction="row" spacing={1} sx={{ mt: 0.8, justifyContent: 'flex-end' }}>
            <Button size="small" onClick={() => setOp(null)}
              sx={{ fontSize: 11.5, color: neon.muted }}>back</Button>
            <Button size="small" variant="outlined" onClick={apply}
              disabled={choices.length ? !picked.length : !text.trim()}
              sx={{ fontSize: 11.5 }}>
              {choices.length && picked.length > 1 && !single
                ? `apply (${picked.length})` : 'apply'}
            </Button>
          </Stack>
        </Box>
      )}
    </Menu>
  )
}
