import { useEffect, useMemo, useRef, useState } from 'react'
import { Alert, Box, Button, CircularProgress, Link, Stack, TextField, Tooltip, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { useVirtualizer } from '@tanstack/react-virtual'
import { highlight, type TokenKind } from '../lib/highlight'
import { PAGE_LINES, openRepository, pageStart, repositoriesApi, shortCommit, type FileEntry, type RepositoryDetail } from '../lib/repositories'
import { parse, push, useRouteParam } from '../lib/route'
import { SEVERITY_COLOR } from '../lib/severity'
import { neon, themed } from '../theme'

const MONO = `'Share Tech Mono', monospace`
const COLOR: Record<TokenKind, string | undefined> = themed(() => ({
  text: undefined, comment: neon.muted, string: neon.green, number: neon.yellow, keyword: neon.cyan,
}))
const LINE = 20
const parentOf = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf('/')))

/** The pulled copy: directories on the left, one file on the right. */
export function RepositoryFiles({ repo }: { repo: RepositoryDetail }) {
  const file = useRouteParam('repoFile')
  const line = Number(useRouteParam('repoLine')) || null
  const [dir, setDir] = useState(() => parentOf(file ?? ''))
  const [text, setText] = useState('')
  const [query, setQuery] = useState('')
  const list = useQuery({ queryKey: ['repository-files', repo.id, repo.commit, dir], retry: false,
    queryFn: () => repositoriesApi.files(repo.id, dir) })
  const found = useQuery({ queryKey: ['repository-search', repo.id, repo.commit, query], retry: false,
    enabled: query.length > 1, queryFn: () => repositoriesApi.search(repo.id, query) })
  const open = (path: string, at?: number | null) => openRepository(repo.project_code, repo.id, path, at)
  const row = { display: 'block', width: '100%', border: 0, px: 1, py: 0.35, textAlign: 'left', cursor: 'pointer', font: 'inherit',
    fontSize: 12.5, color: 'text.primary', bgcolor: 'transparent', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
    '&:hover, &:focus-visible': { bgcolor: 'action.hover' }, '&[aria-current]': { bgcolor: 'action.selected' } } as const
  return <Box sx={{ display: 'flex', flex: 1, minHeight: 0 }}>
    <Box sx={{ width: 320, flexShrink: 0, borderRight: 1, borderColor: 'divider', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
      <Box component="form" sx={{ p: 1 }} onSubmit={(e) => { e.preventDefault(); setQuery(text.trim()) }}>
        <TextField size="small" fullWidth label="Search names and contents" value={text} helperText="Exact text, any case. Press Enter."
          onChange={(e) => { setText(e.target.value); if (!e.target.value) setQuery('') }} />
      </Box>
      <Box component="nav" aria-label={query ? 'Search results' : 'Files'} sx={{ flex: 1, overflow: 'auto', pb: 1 }}>
        {query ? <>
          {found.isFetching && <CircularProgress size={18} sx={{ m: 1 }} />}
          {found.error && <Alert severity="error">{found.error.message}</Alert>}
          {found.data && <Typography variant="caption" sx={{ px: 1 }} color="text.secondary">
            {found.data.matches.length} matches{found.data.cut ? ` (${found.data.cut})` : ''}</Typography>}
          {found.data?.matches.map((m, i) => <Box component="button" key={i} sx={row} title={m.path}
            onClick={() => open(m.path, m.line)}>
            {m.path}{m.line ? `:${m.line}` : ''}
            {m.text && <Box component="span" sx={{ display: 'block', color: 'text.secondary', fontFamily: MONO, overflow: 'hidden', textOverflow: 'ellipsis' }}>{m.text}</Box>}
          </Box>)}
        </> : <>
          {dir && <Box component="button" sx={row} onClick={() => setDir(parentOf(dir))}>.. ({dir})</Box>}
          {list.isLoading && <CircularProgress size={18} sx={{ m: 1 }} />}
          {list.error && <Alert severity="error">{list.error.message}</Alert>}
          {list.data?.entries.map((e: FileEntry) => <Box component="button" key={e.path} sx={row} title={e.path}
            aria-current={e.path === file ? 'page' : undefined}
            onClick={() => e.kind === 'dir' ? setDir(e.path) : open(e.path)}>
            {e.kind === 'dir' ? `${e.name}/` : e.name}
          </Box>)}
        </>}
      </Box>
    </Box>
    {file ? <FileText key={`${file}:${repo.commit}`} repo={repo} path={file} line={line} />
      : <Typography color="text.secondary" sx={{ p: 2 }}>Choose a file.</Typography>}
  </Box>
}

function FileText({ repo, path, line }: { repo: RepositoryDetail; path: string; line: number | null }) {
  const start = pageStart(line ?? 1)
  const q = useQuery({ queryKey: ['repository-file', repo.id, repo.commit, path, start], retry: false,
    queryFn: () => repositoriesApi.file(repo.id, path, start) })
  const scroller = useRef<HTMLDivElement>(null)
  const lines = useMemo(() => highlight(q.data?.lines ?? [], path), [q.data, path])
  const marks = useMemo(() => new Map((q.data?.findings ?? []).filter((f) => f.line).map((f) => [f.line!, f])), [q.data])
  // The compiler skips this component because of the hook; nothing here relies on it.
  // eslint-disable-next-line react-hooks/incompatible-library
  const rows = useVirtualizer({ count: lines.length, getScrollElement: () => scroller.current, estimateSize: () => LINE, overscan: 20 })
  const count = lines.length
  useEffect(() => {
    if (line && count) rows.scrollToIndex(Math.min(line - start, count - 1), { align: 'center' })
  }, [line, start, count, rows])
  const goto = (n: number) => openRepository(repo.project_code, repo.id, path, n)
  const d = q.data
  return <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    <Stack direction="row" sx={{ px: 1, py: 0.5, gap: 1.5, alignItems: 'center', borderBottom: 1, borderColor: 'divider', flexWrap: 'wrap' }}>
      <Typography sx={{ fontFamily: MONO, fontSize: 13, flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}>{path}{line ? `:${line}` : ''}</Typography>
      <Typography variant="caption" color="text.secondary">commit {shortCommit(repo.commit)}</Typography>
      {d?.web_url && <Link href={line ? `${d.web_url}#L${line}` : d.web_url} target="_blank" rel="noopener noreferrer" variant="caption">Open at the provider</Link>}
      {d && start > 1 && <Button size="small" onClick={() => goto(start - PAGE_LINES)}>Previous lines</Button>}
      {d && start + d.lines.length <= d.total_lines && <Button size="small" onClick={() => goto(start + PAGE_LINES)}>More lines</Button>}
    </Stack>
    {q.isLoading && <CircularProgress size={20} sx={{ m: 2 }} />}
    {q.error && <Alert severity="error">{q.error.message}</Alert>}
    {d?.binary && <Typography color="text.secondary" sx={{ p: 2 }}>This is not a text file.</Typography>}
    {d?.truncated && <Alert severity="info">This file is large, so only its first part is shown.</Alert>}
    <Box ref={scroller} tabIndex={0} role="region" aria-label={`Contents of ${path}`} sx={{ flex: 1, minHeight: 0, overflow: 'auto' }}>
      <Box sx={{ height: rows.getTotalSize(), position: 'relative', fontFamily: MONO, fontSize: 12.5 }}>
        {rows.getVirtualItems().map((v) => {
          const n = start + v.index
          const mark = marks.get(n)
          return <Box key={v.key} sx={{ position: 'absolute', top: 0, left: 0, minWidth: '100%', height: LINE, lineHeight: `${LINE}px`,
            transform: `translateY(${v.start}px)`, whiteSpace: 'pre', display: 'flex', bgcolor: n === line ? 'action.selected' : undefined }}>
            <Tooltip title={mark ? `${mark.severity}: ${mark.title}` : ''}>
              <Box component="button" aria-label={mark ? `Line ${n}, open finding ${mark.title}` : `Line ${n}`} onClick={() => {
                if (mark) push({ ...parse(window.location.pathname), finding: mark.id })
                else goto(n)
              }} sx={{ width: 64, flexShrink: 0, border: 0, p: 0, pr: 1.5, mr: 1, textAlign: 'right', font: 'inherit', cursor: 'pointer', bgcolor: 'transparent',
                color: mark ? SEVERITY_COLOR[mark.severity] : 'text.secondary',
                borderRight: `3px solid ${mark ? SEVERITY_COLOR[mark.severity] : 'transparent'}` }}>{n}</Box>
            </Tooltip>
            <span>{lines[v.index].map((t, i) => <Box component="span" key={i} sx={{ color: COLOR[t.kind] }}>{t.text}</Box>)}</span>
          </Box>
        })}
      </Box>
    </Box>
  </Box>
}
