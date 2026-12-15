/**
 * The ordinary-Markdown corrections a document workspace needs, and the
 * path tree its documents are listed under.
 *
 * Everything here is pure and imports nothing, so `lib/reportMarkdown.tsx`
 * and the report types panel can ask one function "which line does this
 * block start on" without the editor chunk pulling in the renderer or the
 * other way round.
 */

/** THE MARKDOWN PREVIEW RENDERS EVERY BLOCK AS ITS OWN BOX.
 *
 *  That is what makes a preview honest anywhere else — an unsupported
 *  construct stays where it was typed. In running prose it is wrong: a
 *  paragraph, then a blank line, then another paragraph is ONE paragraph
 *  to CommonMark, and rendering the second as a separate block puts a
 *  full block's margin between two halves of one sentence.
 *
 *  The rule: a block that starts one blank line after the block before
 *  it, and is of the same flowing kind, is part of that block. Anything
 *  separated by more than one blank line, and every heading, list, fence,
 *  table, quote or rule, starts a block of its own. A list whose items
 *  continue after a blank line is one list.
 *
 *  `groupBlocks` merges on this rule. It is generic over any block type
 *  carrying `kind`, `line`, `text`/`items`, so the renderer's own `Block`
 *  stays the renderer's own type.
 */
export interface DocBlock {
  kind: string
  line?: number
  /** How many source lines the block covers, when the parser knows. A
   *  paragraph of two lines starts one line after the block above it and
   *  still begins on the very next line only if it is ONE line long. */
  span?: number
  text?: string
  items?: string[]
  ordered?: boolean
}

export function groupBlocks<T extends DocBlock>(blocks: readonly T[]): T[] {
  const out: T[] = []
  for (const b of blocks) {
    const prev = out[out.length - 1]
    const adjacent = prev && b.line != null && prev.line != null
      && b.line === prev.line + (prev.span ?? 1) + 1
    if (adjacent && b.kind === 'para' && prev.kind === 'para'
        && typeof prev.text === 'string' && typeof b.text === 'string') {
      out[out.length - 1] = { ...prev, text: `${prev.text ?? ''}\n${b.text}` }
      continue
    }
    if (adjacent && b.kind === 'list' && prev.kind === 'list'
        && prev.ordered === b.ordered && Array.isArray(prev.items)
        && Array.isArray(b.items)) {
      out[out.length - 1] = { ...prev, items: [...(prev.items ?? []), ...(b.items ?? [])] }
      continue
    }
    out.push(b)
  }
  return out
}
