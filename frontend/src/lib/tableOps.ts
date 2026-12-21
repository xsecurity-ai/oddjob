/** Filtering, sorting and paging the whole row set, in the browser.
 *
 * This is the client-side half of DataTable's two modes. The table
 * component renders exactly one page at a time, so it cannot be the thing
 * that orders or filters: sorting a page is not sorting the table, and
 * filtering a page would hide rows from that page while the footer went on
 * describing the whole set. Both therefore happen here, over everything,
 * before the slice.
 *
 * The other mode is `lib/useServerTable.ts`, where the database does all
 * three because the row count makes doing it here wrong as well as slow.
 * The two agree on the operator names so that a filter means the same
 * thing whichever side evaluates it — see `lib/columns.ts`, and
 * `backend/app/filtering.py` for the SQL end of the same list.
 *
 * `items` is a list and `logicOperator` joins it, so any number of
 * conditions combine with AND or OR. An operator that is not recognised
 * keeps the row rather than dropping it: a filter we failed to understand
 * must not silently hide findings.
 */
import {
  filterableColumns, isArmed,
  type ColumnDef, type FilterModel, type SortModel,
} from './columns'

type Row = Record<string, unknown>

/** What a filter compares for this column: `filterValue` when the
 *  column has one, otherwise the shown value. */
function filterValues(row: Row, col: ColumnDef | undefined, field: string): unknown[] {
  if (typeof col?.filterValue === 'function') {
    let v: unknown
    try { v = col.filterValue(row) } catch { v = cellValue(row, col, field) }
    return Array.isArray(v) ? (v.length ? v : ['']) : [v]
  }
  return [cellValue(row, col, field)]
}

/** The value a column shows for a row, honouring `valueGetter`. */
export function cellValue(row: Row, col: ColumnDef | undefined, field: string): unknown {
  const raw = row[field]
  const get = col?.valueGetter
  if (typeof get !== 'function') return raw
  try {
    return get(raw, row)
  } catch {
    // A valueGetter is view code and may assume more about the row than
    // it is given. Falling back to the raw field is better than taking
    // the whole table down with it.
    return raw
  }
}

const str = (v: unknown) => (v == null ? '' : String(v))
const lower = (v: unknown) => str(v).toLowerCase()
const empty = (v: unknown) => v == null || v === ''
const num = (v: unknown) => (typeof v === 'number' ? v : Number(str(v)))

function matches(value: unknown, op: string, target: unknown): boolean {
  switch (op) {
    case 'contains': return lower(value).includes(lower(target))
    case 'doesNotContain': return !lower(value).includes(lower(target))
    case 'equals': return lower(value) === lower(target)
    case 'doesNotEqual': return lower(value) !== lower(target)
    case 'startsWith': return lower(value).startsWith(lower(target))
    case 'endsWith': return lower(value).endsWith(lower(target))
    case 'isEmpty': return empty(value)
    case 'isNotEmpty': return !empty(value)
    case 'isAnyOf': {
      // A single value (left over from switching the operator) is a list
      // of one, not "match everything".
      const list = Array.isArray(target) ? target : [target]
      return list.length === 0 || list.some((t) => lower(value) === lower(t))
    }
    case 'is':
      if (typeof value === 'boolean' || target === 'true' || target === 'false') {
        return empty(target) ? true : Boolean(value) === (str(target) === 'true')
      }
      return lower(value) === lower(target)
    case 'not': return lower(value) !== lower(target)
    case 'after': return str(value) > str(target)
    case 'onOrAfter': return str(value) >= str(target)
    case 'before': return str(value) < str(target)
    case 'onOrBefore': return str(value) <= str(target)
    // An empty cell is not 0: `Number('')` is, so "port < 10" used to
    // match every row with no port. The server-side tables never did.
    case '=': return !empty(value) && num(value) === num(target)
    case '!=': return empty(value) || num(value) !== num(target)
    case '>': return !empty(value) && num(value) > num(target)
    case '>=': return !empty(value) && num(value) >= num(target)
    case '<': return !empty(value) && num(value) < num(target)
    case '<=': return !empty(value) && num(value) <= num(target)
    default:
      // Unknown operator: keep the row. Hiding data because we did not
      // recognise a filter is the one outcome worth ruling out.
      return true
  }
}

export function filterRows<T extends Row>(
  rows: readonly T[], model: FilterModel | undefined, columns: ColumnDef[],
): readonly T[] {
  if (!model) return rows
  const byField = new Map(columns.map((c) => [c.field, c]))
  // `isArmed` is shared with the server-side query builder and the "this
  // table is filtered" chip, so all three agree on what counts as a live
  // condition.
  const items = (model.items ?? []).filter(isArmed)
  const quick = (model.quickFilterValues ?? []).filter(Boolean).map((q) => lower(q))

  if (!items.length && !quick.length) return rows

  const linkOr = model.logicOperator === 'or'
  // The search box requires every term by default, across any column.
  // "acme 500" should mean both.
  const quickAll = (model.quickFilterLogicOperator ?? 'and') !== 'or'
  // A column excluded from filtering is excluded from the search too —
  // the same list the panel offers. Credentials relies on it: a secret
  // must not be discoverable by typing fragments of it into a box and
  // watching rows disappear. This used to read every column.
  const searchable = filterableColumns(columns)

  return rows.filter((row) => {
    if (items.length) {
      const results = items.map((i) => {
        const f = String(i.field)
        return filterValues(row, byField.get(f), f)
          .some((v) => matches(v, String(i.operator), i.value))
      })
      const pass = linkOr ? results.some(Boolean) : results.every(Boolean)
      if (!pass) return false
    }
    if (quick.length) {
      const haystack = searchable
        .map((c) => filterValues(row, c, c.field).map(lower).join('\u0000'))
        .join('\u0000')
      const hits = quick.map((q) => haystack.includes(q))
      if (!(quickAll ? hits.every(Boolean) : hits.some(Boolean))) return false
    }
    return true
  })
}

/** Compare two cell values, guessing at the type from the values. */
function compare(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0
  if (a == null) return -1
  if (b == null) return 1
  if (typeof a === 'number' && typeof b === 'number') return a - b
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b)
  const na = Number(a), nb = Number(b)
  if (!Number.isNaN(na) && !Number.isNaN(nb) && str(a).trim() !== '' && str(b).trim() !== '') {
    return na - nb
  }
  // localeCompare with numeric so host9 sorts before host10.
  return str(a).localeCompare(str(b), undefined, { numeric: true, sensitivity: 'base' })
}

export function sortRows<T extends Row>(
  rows: readonly T[], model: SortModel | undefined, columns: ColumnDef[],
): readonly T[] {
  const active = (model ?? []).filter((s) => s.sort)
  if (!active.length) return rows
  const byField = new Map(columns.map((c) => [c.field, c]))
  // Copy: Array.prototype.sort mutates, and `rows` belongs to the query
  // cache — sorting it in place would reorder the cached response.
  return [...rows].sort((x, y) => {
    for (const s of active) {
      const col = byField.get(s.field)
      const a = cellValue(x, col, s.field)
      const b = cellValue(y, col, s.field)
      // A column may define its own order, and some depend on it being
      // honoured: severity is a string, so the generic comparator sorts
      // it critical, high, info, low, medium — putting "info" third,
      // which is actively misleading on a findings table.
      let c: number
      const cmp = col?.sortComparator as
        | ((a: unknown, b: unknown) => number) | undefined
      if (typeof cmp === 'function') {
        try { c = cmp(a, b) } catch { c = compare(a, b) }
      } else {
        c = compare(a, b)
      }
      if (c !== 0) return s.sort === 'desc' ? -c : c
    }
    return 0
  })
}

/** One page, clamped so a shrinking result set cannot strand the view
 *  on a page that no longer exists. */
export function pageOf<T>(rows: readonly T[], page: number, size: number): {
  rows: readonly T[]; page: number; pages: number
} {
  if (size <= 0) return { rows, page: 0, pages: 1 }
  const pages = Math.max(1, Math.ceil(rows.length / size))
  const p = Math.min(Math.max(0, page), pages - 1)
  return { rows: rows.slice(p * size, p * size + size), page: p, pages }
}
