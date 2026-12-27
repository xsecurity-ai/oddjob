/** Coloring source code, one line at a time.
 *
 *  Small and approximate on purpose. The file is somebody else's and may be
 *  built to be awkward, so this is one forward scan with no pattern that can
 *  back up over the line, and it produces plain strings for React to render
 *  as text: nothing from a repository is ever treated as markup.
 */
export type TokenKind = 'text' | 'comment' | 'string' | 'number' | 'keyword'
export interface Token { kind: TokenKind; text: string }

interface Lang { line: string[]; block?: [string, string]; quotes: string; words: Set<string> }

const words = (s: string) => new Set(s.split(' '))
const C_LIKE = words('abstract as async await bool boolean break byte case catch char class const continue '
  + 'default defer delete do double else enum export extends false final finally float fn for foreach from func '
  + 'function go if impl implements import in instanceof int interface internal let long loop match mod mut namespace '
  + 'new nil null override package private protected pub public range readonly return self short static string struct '
  + 'super switch this throw throws trait true try type typeof undefined unsafe use using val var virtual void when '
  + 'where while with yield')
const PY = words('and as assert async await break class continue def del elif else except False finally for from '
  + 'global if import in is lambda None nonlocal not or pass raise return self True try while with yield')
const RB = words('alias and begin break case class def do else elsif end ensure false for if in module next nil not '
  + 'or raise redo rescue retry return self super then true undef unless until when while yield require')
const SH = words('case do done elif else esac export fi for function if in local return set shift then until while')
const SQL = words('add all alter and as asc begin by case check column commit constraint create cross default delete '
  + 'desc distinct drop else end exists foreign from full grant group having if in index inner insert into is join '
  + 'key left like limit not null on or order outer primary references return revoke right select set table then '
  + 'union unique update values view when where with')
const DATA = words('true false null yes no on off')

const c: Lang = { line: ['//'], block: ['/*', '*/'], quotes: '"\'`', words: C_LIKE }
const hash = (w: Set<string>): Lang => ({ line: ['#'], quotes: '"\'', words: w })
const LANGS: Record<string, Lang> = {
  py: hash(PY), rb: hash(RB), sh: hash(SH), bash: hash(SH), dockerfile: hash(SH), makefile: hash(SH),
  yml: hash(DATA), yaml: hash(DATA), toml: hash(DATA), ini: { line: ['#', ';'], quotes: '"\'', words: DATA },
  env: hash(DATA), properties: hash(DATA), tf: { ...c, line: ['#', '//'] },
  json: { line: [], quotes: '"', words: DATA },
  sql: { line: ['--'], block: ['/*', '*/'], quotes: '\'"', words: SQL },
  php: { ...c, line: ['//', '#'] },
  html: { line: [], block: ['<!--', '-->'], quotes: '"\'', words: new Set() },
  css: { line: [], block: ['/*', '*/'], quotes: '"\'', words: new Set() },
}
LANGS.xml = LANGS.vue = LANGS.svg = LANGS.html
LANGS.scss = LANGS.less = LANGS.css
for (const x of ['js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'go', 'java', 'kt', 'cs', 'c', 'h', 'cc', 'cpp', 'hpp',
  'rs', 'swift', 'scala', 'dart', 'groovy', 'gradle', 'sol']) LANGS[x] = c

export function languageOf(path: string): Lang | null {
  const name = path.slice(path.lastIndexOf('/') + 1).toLowerCase()
  return LANGS[name] ?? (name.startsWith('.env') ? LANGS.env : LANGS[name.slice(name.lastIndexOf('.') + 1)]) ?? null
}

const wordAt = /[A-Za-z_$][\w$]*/y
const numberAt = /\d[\w.]*/y

/** The tokens of each line. A block comment carries over to the next. */
export function highlight(lines: readonly string[], path: string): Token[][] {
  const lang = languageOf(path)
  if (!lang) return lines.map((text) => [{ kind: 'text', text }])
  let open = false
  return lines.map((s) => {
    const out: Token[] = []
    const add = (kind: TokenKind, text: string) => {
      if (!text) return
      const last = out[out.length - 1]
      if (last?.kind === kind) last.text += text
      else out.push({ kind, text })
    }
    let i = 0
    while (i < s.length) {
      if (open && lang.block) {
        const end = s.indexOf(lang.block[1], i)
        const to = end < 0 ? s.length : end + lang.block[1].length
        add('comment', s.slice(i, to))
        open = end < 0
        i = to
        continue
      }
      if (lang.block && s.startsWith(lang.block[0], i)) {
        // Past the opener first, so `/*/` does not close itself.
        add('comment', lang.block[0])
        i += lang.block[0].length
        open = true
        continue
      }
      if (lang.line.some((m) => s.startsWith(m, i))) {
        add('comment', s.slice(i))
        break
      }
      const ch = s[i]
      if (lang.quotes.includes(ch)) {
        let j = i + 1
        while (j < s.length && s[j] !== ch) j += s[j] === '\\' ? 2 : 1
        j = Math.min(j + 1, s.length)
        add('string', s.slice(i, j))
        i = j
        continue
      }
      wordAt.lastIndex = i
      const w = wordAt.exec(s)
      if (w) {
        const known = lang.words.has(w[0]) || (lang.words === SQL && SQL.has(w[0].toLowerCase()))
        add(known ? 'keyword' : 'text', w[0])
        i += w[0].length
        continue
      }
      numberAt.lastIndex = i
      const n = numberAt.exec(s)
      if (n) {
        add('number', n[0])
        i += n[0].length
        continue
      }
      add('text', ch)
      i++
    }
    return out
  })
}
