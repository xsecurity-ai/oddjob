import { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Box, Button, Divider, List, ListItemButton, ListItemText, Stack, Typography } from '@mui/material'
import { ApiError, type Target, type Vuln } from '../lib/api'
import { useAuth } from '../lib/auth'
import { INTEL_GUIDE, canShowIntelPages, intelApi, intelLines, intelNextPage, intelReadNext, intelRoot, isIntelReadOnly, isIntelSystem, type IntelDirectory, type IntelFile, type IntelLocator, type IntelPosition, type IntelRevision } from '../lib/intel'
import { IntelChangeDialog, type IntelAction } from './IntelChangeDialog'
import { IntelBackfillDialog } from './IntelBackfillDialog'
import { IntelLines } from './IntelText'
import { MarkdownView } from './reportMarkdown'

const parentOf = (path: string) => path.replace(/\/$/, '').replace(/[^/]+$/, '')
const folder = (path: string) => path.endsWith('/') ? path : path + '/'
const rowSx = { overflowWrap: 'anywhere' } as const
const actionsSx = { display: 'flex', flexWrap: 'wrap', gap: 1 } as const

function FileRead({ project, target, locator, revision, line, children }: {
  project: string; target: number; locator: IntelLocator; revision?: number; line?: number
  children?: (file: IntelFile) => React.ReactNode
}) {
  const q = useInfiniteQuery({
    queryKey: ['intel', 'read', project, target, locator, revision, line],
    queryFn: ({ pageParam, signal }) => intelApi.read(locator, project, pageParam, revision, signal),
    initialPageParam: (line ? { start_line: line } : {}) as IntelPosition,
    getNextPageParam: intelReadNext, retry: false,
  })
  const pages = canShowIntelPages(q) ? q.data?.pages : undefined
  const head = pages?.[0]
  if (q.isPending) return <Typography role="status">Reading Intel file…</Typography>
  if (!pages || !head || head.target_id !== target) {
    return <Alert severity="warning">{q.error instanceof ApiError && q.error.status === 404
      ? 'This file is unavailable in this project. It may have been removed.' : q.error?.message ?? 'This file is unavailable on this target.'}</Alert>
  }
  const mixed = pages.some((p) => p.version !== head.version || p.path !== head.path)
  const lines = intelLines(mixed ? [head] : pages)
  const guide = isIntelSystem(head)
  return <Stack spacing={1}>
    <Typography variant="subtitle1" sx={rowSx}>{head.title || head.path}</Typography>
    <Typography variant="caption" sx={rowSx}>{head.path} · {guide ? 'Application-owned guide · Read-only'
      : head.version === 'absent' ? 'Not yet written' : head.version}
      {head.bytes != null && ` · ${head.bytes} bytes`}</Typography>
    {children?.(head)}
    {(!guide && (head.version === 'absent' || (head.bytes === 0 && !line))) || !lines.length
      ? <Typography color="text.secondary">{line ? 'No text at the requested line.' : guide ? 'No guide text was returned.' : 'This file is blank.'}</Typography>
      : /\.md$/i.test(head.path) && !line && !guide
        ? <MarkdownView markdown={lines.map(([, text]) => text).join('\n')} options={{ inertLinks: true }} fontSize={15} />
        : <IntelLines lines={lines} marked={line ? [line] : []} />}
    {mixed ? <Alert severity="warning" action={<Button onClick={() => void q.refetch()}>Reload</Button>}>
      The file changed while loading more. Showing only the first range.
    </Alert> : <>
      {q.isFetchNextPageError && <Alert severity="error">Could not load the next range: {q.error?.message}</Alert>}
      {q.hasNextPage && <Button size="small" disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>Load more lines</Button>}
      {!q.hasNextPage && pages.at(-1)?.more && <Alert severity="warning">The remaining text could not be loaded.</Alert>}
    </>}
  </Stack>
}

function History({ project, file, deleted, mayWrite, onAction }: {
  project: string; file: IntelFile & { file_id: number }; deleted: boolean; mayWrite: boolean; onAction: (action: IntelAction) => void
}) {
  const [opened, setOpened] = useState<IntelRevision>()
  const q = useInfiniteQuery({
    queryKey: ['intel', 'history', project, file.file_id, file.path, deleted],
    queryFn: async ({ pageParam, signal }) => {
      const page = await intelApi.ls<IntelRevision>(file.path, project, pageParam, signal, deleted ? file.file_id : undefined)
      if (page.items.some((row) => !row.revision || !row.operation || (row.file_id != null && row.file_id !== file.file_id))) {
        throw new Error('History is unavailable for this file. It may have moved or been removed.')
      }
      return page
    },
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false,
  })
  const pages = canShowIntelPages(q) ? q.data?.pages : undefined
  return <Stack spacing={1}>
    <Typography variant="subtitle2">Version history</Typography>
    {q.isPending && <Typography role="status">Loading history…</Typography>}
    {q.error && <Alert severity="error">{q.error.message}</Alert>}
    {pages && !pages.some((p) => p.items.length) && <Typography color="text.secondary">No revisions recorded.</Typography>}
    {pages?.flatMap((p) => p.items).map((rev) => <Box key={rev.version} sx={actionsSx}>
      <Button size="small" onClick={() => setOpened(opened?.version === rev.version ? undefined : rev)}>
        {rev.version} · {rev.operation}
      </Button>
      <Typography variant="caption" sx={{ alignSelf: 'center', ...rowSx }}>{[rev.created_at && new Date(rev.created_at).toLocaleString(), rev.actor, rev.source, rev.reason].filter(Boolean).join(' · ')}</Typography>
    </Box>)}
    {pages && q.hasNextPage && <Button size="small" disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>More revisions</Button>}
    {pages && opened && <>
      <Divider />
      <FileRead project={project} target={file.target_id} locator={{ file_id: file.file_id }} revision={opened.revision}>
        {() => mayWrite && (deleted || opened.version !== file.version) && <Button size="small" onClick={() => onAction({
          kind: 'restore', file, revision: opened.revision, revisionPath: opened.path, deleted,
        })}>Review restore</Button>}
      </FileRead>
    </>}
  </Stack>
}

export function TargetIntel({ target, project, findings, initialFile, initialLine }: {
  target: Pick<Target, 'id' | 'host' | 'notes'>; project: string; findings: Vuln[]; initialFile?: number; initialLine?: number
}) {
  const { canWrite, roleOn } = useAuth()
  const mayWrite = canWrite(project)
  const purge = roleOn(project) === 'admin'
  const root = intelRoot(target.id)
  const trash = root + '.trash/'
  const [directory, setDirectory] = useState(root)
  const [selected, setSelected] = useState<IntelLocator | undefined>(initialFile ? { file_id: initialFile } : undefined)
  const [line, setLine] = useState(initialLine)
  const [deleted, setDeleted] = useState<IntelFile & { file_id: number }>()
  const [showHistory, setShowHistory] = useState(false)
  const [action, setAction] = useState<IntelAction>()
  const [importing, setImporting] = useState(false)
  const [warnings, setWarnings] = useState<string[]>([])
  const ls = useInfiniteQuery({
    queryKey: ['intel', 'ls', project, directory],
    queryFn: ({ pageParam, signal }) => intelApi.ls<IntelFile | IntelDirectory>(directory, project, pageParam, signal),
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false,
    enabled: target.id > 0,
  })
  function select(file?: IntelLocator) {
    setSelected(file); setLine(undefined); setShowHistory(false); setDeleted(undefined)
  }
  function go(path: string) { setDirectory(path); select() }
  const pages = canShowIntelPages(ls) ? ls.data?.pages : undefined
  const items = pages?.flatMap((p) => p.items) ?? []
  const brief = pages?.[0]?.readme_preview
  const isTrash = directory === trash
  const readme = root + 'README.md'
  const guide = root + INTEL_GUIDE
  if (target.id <= 0) return null
  return <Stack spacing={1.5}>
    <Typography variant="caption" color="text.secondary">{mayWrite
      ? 'Visible to projects this target is shared with. Keep credentials and private project data out of Intel.'
      : `Read-only in ${project}.`}</Typography>
    <Box sx={actionsSx}>
      <Button size="small" onClick={() => go(root)}>Intel root</Button>
      {directory !== root && <Button size="small" onClick={() => go(parentOf(directory))}>Up one folder</Button>}
      <Button size="small" onClick={() => { go(root); select({ path: readme }) }}>README.md</Button>
      <Button size="small" onClick={() => { go(root); select({ path: guide }) }}>Intel guide ({INTEL_GUIDE})</Button>
      <Button size="small" onClick={() => go(trash)}>Trash</Button>
      {mayWrite && !isTrash && !ls.isError && <Button size="small" variant="outlined" onClick={() => setAction({ kind: 'create', directory })}>New file</Button>}
      {mayWrite && !ls.isError && (!!target.notes || findings.length > 0) && <Button size="small" onClick={() => setImporting(true)}>Preview legacy import</Button>}
    </Box>
    {warnings.length > 0 && <Alert severity="warning" onClose={() => setWarnings([])}>{warnings.join(' · ')}</Alert>}
    <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'minmax(175px, 1fr) minmax(0, 3fr)' }, gap: 2 }}>
      <Stack spacing={0.5}>
        <Typography variant="subtitle2" sx={rowSx}>{directory.slice(root.length) || 'intel/'}</Typography>
        {ls.isPending && <Typography role="status">Loading folder…</Typography>}
        {ls.error && <Alert severity="error" action={<Button onClick={() => void ls.refetch()}>Retry</Button>}>{ls.error.message}</Alert>}
        {ls.isSuccess && items.length === 0 && <Typography color="text.secondary">{isTrash ? 'Trash is empty.' : 'No files in this folder.'}</Typography>}
        <List disablePadding dense>
          {items.map((item) => <ListItemButton key={item.type === 'directory' ? item.path : item.file_id || item.path}
            selected={item.type !== 'directory' && ((selected && ('file_id' in selected ? selected.file_id === item.file_id
              : selected.path === item.path)) || deleted?.file_id === item.file_id)}
            onClick={() => {
              if (item.type === 'directory') go(folder(item.path))
              else if (isTrash && item.file_id && !isIntelReadOnly(item)) { select(); setDeleted({ ...item, file_id: item.file_id }) }
              else select(item.file_id ? { file_id: item.file_id } : { path: item.path })
            }}>
            <ListItemText sx={rowSx}
              primary={item.type === 'directory' ? folder(item.path).slice(directory.length) : item.title || item.path.slice(root.length)}
              secondary={item.type !== 'directory' ? [item.path.slice(root.length), isIntelSystem(item) && 'Application-owned guide',
                isIntelReadOnly(item) && 'Read-only', item.summary].filter(Boolean).join(' · ') : undefined} />
          </ListItemButton>)}
        </List>
        {pages && ls.hasNextPage && <Button size="small" disabled={ls.isFetching} onClick={() => void ls.fetchNextPage()}>More entries</Button>}
      </Stack>
      <Box sx={{ minWidth: 0, overflowWrap: 'anywhere' }}>
        {!selected && !deleted && directory === root && !ls.isError && brief && <Stack spacing={1}>
          <Typography variant="overline" color="text.secondary">README preview</Typography>
          <MarkdownView markdown={brief} options={{ inertLinks: true }} fontSize={15} />
          <Button size="small" sx={{ alignSelf: 'flex-start' }} onClick={() => select({ path: readme })}>Open full README</Button>
        </Stack>}
        {selected && <FileRead project={project} target={target.id} locator={selected} line={line}>
          {(file) => <>
            <Box sx={actionsSx}>
              {line && <Button size="small" onClick={() => setLine(undefined)}>Read from start</Button>}
              {parentOf(file.path) !== directory && <Button size="small" onClick={() => setDirectory(parentOf(file.path))}>Show containing folder</Button>}
              {mayWrite && !isIntelReadOnly(file) && <Button size="small" onClick={() => setAction({ kind: 'edit', file })}>{file.version === 'absent' ? 'Write README' : 'Edit'}</Button>}
              {!isIntelReadOnly(file) && file.file_id && <Button size="small" aria-expanded={showHistory} onClick={() => setShowHistory(!showHistory)}>History</Button>}
              {mayWrite && !isIntelReadOnly(file) && file.path !== readme && file.version !== 'absent' && <>
                <Button size="small" onClick={() => setAction({ kind: 'move', file })}>Move</Button>
                <Button size="small" color="error" onClick={() => setAction({ kind: 'remove', file })}>Remove</Button>
              </>}
            </Box>
            {!isIntelReadOnly(file) && showHistory && file.file_id && <History key={file.file_id} project={project} file={{ ...file, file_id: file.file_id }} deleted={false} mayWrite={mayWrite} onAction={setAction} />}
          </>}
        </FileRead>}
        {deleted && <Stack spacing={1}>
          <Typography sx={rowSx}>{deleted.path} · {deleted.version}</Typography>
          {mayWrite && <Typography variant="body2" color="text.secondary">Choose a revision below to preview and restore it.</Typography>}
          {purge && <Button size="small" color="error" onClick={() => setAction({ kind: 'purge', file: deleted })}>Permanently purge</Button>}
          <History key={deleted.file_id} project={project} file={deleted} deleted mayWrite={mayWrite} onAction={setAction} />
        </Stack>}
      </Box>
    </Box>
    {action && mayWrite && <IntelChangeDialog action={action} target={target.id} project={project} onClose={() => setAction(undefined)}
      onSaved={(changed, messages) => {
        if (action.kind === 'remove' || action.kind === 'purge') select()
        else if (changed?.path.startsWith(root)) { go(parentOf(changed.path)); select({ file_id: changed.file_id }) }
        setWarnings(messages ?? []); setAction(undefined)
      }} />}
    {importing && mayWrite && <IntelBackfillDialog target={target} findings={findings} project={project} onClose={() => setImporting(false)} />}
  </Stack>
}
