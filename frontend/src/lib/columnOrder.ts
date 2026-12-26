/** The order a user has dragged a table's columns into.
 *
 *  `order` holds field names. A column it does not name, one added since it
 *  was saved, stays where its definition put it: after whichever column it
 *  follows there. */
export function orderColumns<T extends { field: string }>(columns: T[], order: string[]): T[] {
  if (!order.length) return columns
  const left = new Map(columns.map((c) => [c.field, c]))
  const out = order.flatMap((f) => {
    const c = left.get(f)
    left.delete(f)
    return c ? [c] : []
  })
  columns.forEach((c, i) => {
    if (!left.has(c.field)) return
    const before = columns[i - 1]?.field
    const at = before ? out.findIndex((x) => x.field === before) + 1 : 0
    out.splice(at, 0, c)
  })
  return out
}

/** `fields` with `moved` put just before or just after `target`. */
export function moveColumn(
  fields: string[], moved: string, target: string, after: boolean,
): string[] {
  if (moved === target || !fields.includes(moved) || !fields.includes(target)) return fields
  const rest = fields.filter((f) => f !== moved)
  rest.splice(rest.indexOf(target) + (after ? 1 : 0), 0, moved)
  return rest
}
