import { useLayoutEffect, useRef, useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Box, Breadcrumbs, Button, List, ListItemButton, Skeleton, Stack, Tooltip, Typography } from '@mui/material'
import ArrowBack from '@mui/icons-material/ArrowBack'
import DescriptionOutlined from '@mui/icons-material/DescriptionOutlined'
import FolderOutlined from '@mui/icons-material/FolderOutlined'
import LinkOutlined from '@mui/icons-material/LinkOutlined'
import { build, type Route } from '../lib/route'
import { canShowIntelPages, intelApi, intelLines, intelNextPage, intelReadNext, intelRoot, isIntelSystem, type IntelDirectory, type IntelFile } from '../lib/intel'
import { IntelLines } from './IntelText'
import { MarkdownView } from './reportMarkdown'

type Entry = IntelDirectory & Pick<IntelFile, 'host' | 'projects' | 'target_id'>
type Selection = NonNullable<Route['intelBrowse']>
const READ_ME = 'README.md'
const titleSx = { fontSize: 11, letterSpacing: '0.12em', fontWeight: 700, color: 'text.secondary' } as const
const rowSx = { gap: 1.25, minHeight: 46, px: 1.5, py: 0.75, borderRadius: 1, alignItems: 'center',
  borderInlineStart: '3px solid transparent', '&.Mui-selected': { borderInlineStartColor: 'primary.main' } } as const
const targetRowSx = { ...rowSx, display: 'block', width: '100%', textAlign: 'left',
  minHeight: { xs: 44, lg: 32 }, py: 0.5, px: 1.25 } as const
const iconSx = { fontSize: 19, color: 'text.secondary' } as const
const scrollSx = { minHeight: 0, minWidth: 0, overflow: 'auto', overscrollBehavior: 'contain' } as const
const paneSx = { ...scrollSx, scrollPaddingBottom: '4rem', borderRight: { lg: '1px solid' }, borderColor: { lg: 'divider' }, bgcolor: 'background.paper' } as const
const moreSx = { position: 'sticky', bottom: 0, zIndex: 1, px: 1, py: 0.5, bgcolor: 'background.paper', borderTop: 1, borderColor: 'divider' } as const
const nameOf = (path: string) => path.split('/').filter(Boolean).at(-1) ?? path
const parentOf = (path: string) => path.replace(/\/$/, '').replace(/[^/]+$/, '')
const isDirectory = (entry: IntelDirectory | IntelFile): entry is IntelDirectory => entry.type === 'directory'
type Pane = 'targets' | 'folders' | 'reader'

function entryButton(pane: HTMLElement, paths: Set<string>) {
  return [...pane.querySelectorAll<HTMLButtonElement>('[data-entry]')].find((button) => paths.has(button.getAttribute('data-entry')!))
}

function listing<T>(path: string, project: string | undefined, enabled = true) {
  return {
    queryKey: ['intel', 'ls', project, path],
    queryFn: ({ pageParam, signal }: { pageParam: string | undefined; signal: AbortSignal }) => intelApi.ls<T>(path, project, pageParam, signal),
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false, enabled,
    staleTime: 30_000,
  }
}

function Loading({ label }: { label: string }) {
  return <Stack role="status" aria-label={label} sx={{ px: 2 }} spacing={0.75}>
    {[0, 1, 2].map((i) => <Skeleton key={i} animation={false} height={36} width={i === 1 ? '70%' : '95%'} />)}
  </Stack>
}

function Failure({ label, retry }: { label: string; retry: () => void }) {
  return <Alert severity="warning" action={<Button color="inherit" size="small" onClick={retry}>Retry</Button>}>{label}</Alert>
}

function Empty({ title, detail }: { title: string; detail: string }) {
  return <Stack spacing={1} sx={{ maxWidth: 460, mt: { xs: 2, md: 5 } }}>
    <Box sx={{ display: 'grid', placeItems: 'center', width: 42, height: 42, borderRadius: 2, bgcolor: 'action.hover', color: 'primary.main', mb: 0.75 }}>
      <DescriptionOutlined fontSize="small" />
    </Box>
    <Typography component="h2" variant="h6">{title}</Typography>
    <Typography variant="body2" color="text.secondary">{detail}</Typography>
  </Stack>
}

export function IntelLibrary({ route, onSelect, onBackToResults, active }: {
  route: Route; onSelect: (next?: Selection) => void; onBackToResults?: () => void; active: boolean
}) {
  const project = route.project ?? undefined
  const selected = route.intelBrowse
  const target = selected?.target
  const root = target ? intelRoot(target) : ''
  const fileId = selected?.file
  const virtual = selected?.document
  const line = selected?.line
  const reading = !!(fileId || virtual)
  const targetQ = useInfiniteQuery(listing<Entry>('/targets', project, active))
  const read = useInfiniteQuery({
    queryKey: ['intel', 'library-read', project, target, fileId, virtual, line],
    queryFn: async ({ pageParam, signal }) => {
      const page = await intelApi.read(fileId ? { file_id: fileId } : { path: root + virtual }, project, pageParam, undefined, signal)
      if (page.target_id !== target || !page.path.startsWith(root)) throw new Error('This document does not belong to this target.')
      return page
    },
    initialPageParam: line ? { start_line: line } : {}, getNextPageParam: intelReadNext,
    enabled: active && !!target && reading, retry: false, staleTime: 30_000,
  })
  const readPages = canShowIntelPages(read) ? read.data?.pages : undefined
  const doc = readPages?.[0]
  const mixed = !!doc && read.data?.pages.some((p) => p.version !== doc.version || p.path !== doc.path)
  const requestedFolder = selected?.folder
  const scopedFolder = requestedFolder?.startsWith(root) && requestedFolder.endsWith('/') ? requestedFolder : undefined
  const folder = doc ? parentOf(doc.path) : scopedFolder ?? root
  const filesQ = useInfiniteQuery(listing<IntelDirectory | IntelFile>(folder, project,
    active && !!target && (!fileId || !!scopedFolder || !!doc || read.isError)))
  const lines = intelLines(mixed ? [doc] : readPages ?? [])
  const targetPages = canShowIntelPages(targetQ) ? targetQ.data?.pages : undefined
  const filePages = canShowIntelPages(filesQ) ? filesQ.data?.pages : undefined
  const targets = targetPages?.flatMap((p) => p.items) ?? []
  const entries = filePages?.flatMap((p) => p.items) ?? []
  const selectedTarget = targets.find((t) => t.target_id === target) ?? doc ?? entries.find((e): e is IntelFile => !isDirectory(e))
  const host = selectedTarget?.host ?? `Target #${target}`
  const isRoot = folder === root
  const preview = isRoot ? filePages?.[0]?.readme_preview : undefined
  const realEntries = entries.filter((row) => isDirectory(row) || (!isIntelSystem(row) && row.version !== 'absent'))
  const extras = entries.filter((row): row is IntelFile => !isDirectory(row) && isIntelSystem(row))
  const ordered = [...realEntries.filter(isDirectory), ...realEntries.filter((row) => !isDirectory(row))]
  const empty = filesQ.isSuccess && !filesQ.hasNextPage && !filesQ.data.pages.at(-1)?.more && !ordered.length
  const segments = folder.slice(root.length).split('/').filter(Boolean)
  const reader = useRef<HTMLElement>(null)
  const folders = useRef<HTMLElement>(null)
  const targetList = useRef<HTMLElement>(null)
  const targetScroll = useRef(0)
  const folderScroll = useRef(new Map<string, number>())
  const nextFocus = useRef<{ pane: Pane; path?: string }>(undefined)
  const nextPage = useRef<{ pane: 'targets' | 'folders'; count: number; button: HTMLButtonElement }>(undefined)
  const [copy, setCopy] = useState<{ link: string; message: string }>()
  const docLink = build({ view: 'intel', project: route.project, intelBrowse: selected && { ...selected, folder: undefined } })
  useLayoutEffect(() => {
    targetScroll.current = 0
    folderScroll.current.clear()
    nextFocus.current = undefined
    nextPage.current = undefined
  }, [project])
  useLayoutEffect(() => {
    if (reader.current) reader.current.scrollTop = 0
  }, [project, target, folder, fileId, virtual, line])
  useLayoutEffect(() => {
    const node = folders.current
    if (node) node.scrollTop = folderScroll.current.get(folder) ?? 0
  }, [project, folder, reading, active, filesQ.isSuccess])
  const hasTarget = !!target
  useLayoutEffect(() => {
    if (targetList.current) targetList.current.scrollTop = targetScroll.current
  }, [project, active, hasTarget, targetQ.isSuccess])
  useLayoutEffect(() => {
    const request = nextFocus.current
    if (!active || !request) return
    const pane = request.pane === 'targets' ? targetList.current : request.pane === 'folders' ? folders.current : reader.current
    if (!pane) return
    nextFocus.current = undefined
    const row = request.path ? entryButton(pane, new Set([request.path])) : undefined
    const destination = row ?? pane
    destination.focus({ preventScroll: true })
  }, [active, target, folder, reading, fileId, virtual, line])
  useLayoutEffect(() => {
    const request = nextPage.current
    if (!active || !request) return
    const pages = request.pane === 'targets' ? targetQ.data?.pages : filesQ.data?.pages
    const pane = request.pane === 'targets' ? targetList.current : folders.current
    if (!pane || !pages || pages.length <= request.count) return
    nextPage.current = undefined
    if (document.activeElement !== request.button && (request.button.isConnected || document.activeElement !== document.body)) return
    const paths = new Set(pages.slice(request.count).flatMap((page) => page.items.map((row) => row.path)))
    const row = entryButton(pane, paths)
    if (row) {
      row.focus({ preventScroll: true })
      row.scrollIntoView({ block: 'nearest' })
    } else if (!request.button.isConnected) pane.focus({ preventScroll: true })
  }, [active, targetQ.data?.pages, filesQ.data?.pages])

  function select(next?: Selection, returnPath?: string) {
    // A click can hide a pane before its last queued scroll event is delivered.
    if (targetList.current?.clientHeight) targetScroll.current = targetList.current.scrollTop
    if (folders.current?.clientHeight) folderScroll.current.set(folder, folders.current.scrollTop)
    nextPage.current = undefined
    nextFocus.current = { pane: !next ? 'targets' : next.file || next.document ? 'reader' : 'folders', path: returnPath }
    onSelect(next)
  }
  function more(pane: 'targets' | 'folders', button: HTMLButtonElement) {
    const query = pane === 'targets' ? targetQ : filesQ
    if (query.isFetching) return
    nextPage.current = { pane, count: query.data?.pages.length ?? 0, button }
    button.focus({ preventScroll: true })
    void query.fetchNextPage()
  }

  function openFile(row: IntelFile) {
    if (target) select({ target, folder, file: row.file_id ?? undefined, document: row.file_id ? undefined : nameOf(row.path) })
  }
  function openFolder(path: string) {
    if (target) select({ target, folder: path === root ? undefined : path }, reading ? doc?.path : folder.startsWith(path) ? folder : undefined)
  }

  return <Box role="tabpanel" id={onBackToResults ? 'intel-search' : 'intel-browse'} aria-labelledby={onBackToResults ? 'intel-search-tab' : 'intel-browse-tab'}
    hidden={!active} sx={{ flex: 1, minHeight: 0, minWidth: 0, display: active ? 'grid' : 'none', gridTemplateRows: 'minmax(0, 1fr)',
      gridTemplateColumns: { xs: 'minmax(0, 1fr)', lg: target ? 'clamp(260px, 25%, 330px) minmax(190px, 1fr) minmax(0, 2.7fr)' : 'clamp(260px, 25%, 330px) minmax(0, 1fr)' } }}>
    <Box component="nav" aria-label="Targets" ref={targetList} tabIndex={-1}
      onScroll={(e) => { if (e.currentTarget.clientHeight) targetScroll.current = e.currentTarget.scrollTop }}
      sx={{ ...paneSx, display: { xs: target ? 'none' : 'block', lg: 'block' } }}>
      <Stack direction="row" sx={{ position: 'sticky', top: 0, zIndex: 2, bgcolor: 'background.paper', borderBottom: 1, borderColor: 'divider',
        justifyContent: 'space-between', alignItems: 'baseline', px: 2, py: 1.25 }}>
        <Typography component="h2" sx={titleSx}>Targets</Typography>
        {targets.length > 0 && <Typography variant="caption" color="text.secondary" role="status">{targets.length} loaded</Typography>}
      </Stack>
      {!target && <Typography variant="body2" color="text.secondary" sx={{ px: 2, py: 1 }}>Choose a target to browse its documents.</Typography>}
      {targetQ.isPending && <Loading label="Loading targets" />}
      {targetQ.isError && !targetPages && <Failure label="Could not load targets." retry={() => void targetQ.refetch()} />}
      {targetQ.isSuccess && !targets.length && !targetQ.hasNextPage && <Typography variant="body2" color="text.secondary" sx={{ px: 2, py: 1 }}>No visible targets in this scope.</Typography>}
      <List component="div" disablePadding sx={{ px: 0.75, py: 0.5 }}>
        {targets.map((t) => {
          const scope = !project ? `${t.projects.join(', ')} · #${t.target_id}` : undefined
          const label = scope ? `${t.host} — ${scope}` : t.host
          return <Tooltip key={t.target_id} title={label} placement="right" enterDelay={450}>
            <ListItemButton component="button" data-entry={t.path} sx={targetRowSx} aria-label={label}
              selected={t.target_id === target} aria-current={t.target_id === target ? 'true' : undefined}
              onClick={() => { if (t.target_id !== target) select({ target: t.target_id }) }}>
              <Typography component="span" variant="body2" noWrap sx={{ display: 'block', fontWeight: t.target_id === target ? 700 : 500 }}>{t.host}</Typography>
              {scope && <Typography component="span" variant="caption" color="text.secondary" noWrap sx={{ display: 'block' }}>{scope}</Typography>}
            </ListItemButton>
          </Tooltip>
        })}
      </List>
      {targetPages && targetQ.hasNextPage && <Box sx={moreSx}>
        {targetQ.isFetchNextPageError && <Typography role="alert" variant="caption" color="error">Could not load more targets. Try again.</Typography>}
        <Button size="small" fullWidth sx={{ minHeight: 44, '&[aria-disabled="true"]': { color: 'text.disabled' } }} aria-disabled={targetQ.isFetching}
        onClick={(event) => more('targets', event.currentTarget)}>{targetQ.isFetchingNextPage ? 'Loading targets…' : 'Load more targets'}</Button></Box>}
      {!targetQ.hasNextPage && targetPages?.at(-1)?.more && <Alert severity="warning">The remaining targets could not be loaded.</Alert>}
    </Box>

    {target && <Box component="nav" aria-label="Folders and documents" ref={folders} tabIndex={-1}
      onScroll={(e) => { if (e.currentTarget.clientHeight) folderScroll.current.set(folder, e.currentTarget.scrollTop) }}
      sx={{ ...paneSx, display: { xs: reading ? 'none' : 'block', lg: 'block' } }}>
      <Stack spacing={0.5} sx={{ px: 2, pt: 2, pb: 1 }}>
        {onBackToResults && <Button size="small" startIcon={<ArrowBack />} onClick={onBackToResults} sx={{ alignSelf: 'flex-start' }}>Back to results</Button>}
        <Button size="small" startIcon={<ArrowBack />} onClick={() => select(undefined, `/targets/${target}/`)} sx={{ display: { lg: 'none' }, alignSelf: 'flex-start', minHeight: 44 }}>Targets</Button>
        <Typography component="h2" sx={titleSx}>Files</Typography>
        <Typography variant="subtitle2" sx={{ overflowWrap: 'anywhere' }}>{host}</Typography>
        <Breadcrumbs aria-label="Folder path" maxItems={4} separator="/" sx={{ '& ol': { flexWrap: 'wrap' }, overflowWrap: 'anywhere' }}>
          {[{ label: 'Intel', path: root }, ...segments.map((label, i) => ({ label, path: root + segments.slice(0, i + 1).join('/') + '/' }))]
            .map(({ label, path }) => path === folder
              ? <Typography key={path} variant="caption" aria-current="page">{label}</Typography>
              : <Button key={path} size="small" sx={{ minWidth: 0, p: 0, textAlign: 'left', textTransform: 'none' }} onClick={() => openFolder(path)}>{label}</Button>)}
        </Breadcrumbs>
        {!isRoot && <Button size="small" startIcon={<ArrowBack />} onClick={() => openFolder(parentOf(folder))} sx={{ alignSelf: 'flex-start' }}>Parent folder</Button>}
        {preview && <Box component="details" sx={{ display: { lg: 'none' }, mt: 1, overflowWrap: 'anywhere', '& summary': { cursor: 'pointer', py: 1 } }}>
          <Typography component="summary" variant="body2">README preview</Typography>
          <MarkdownView markdown={preview} options={{ inertLinks: true }} fontSize={15} />
        </Box>}
      </Stack>
      {filesQ.isPending && <Loading label="Loading folders and documents" />}
      {filesQ.isError && !filePages && <Failure label="Could not load this folder." retry={() => void filesQ.refetch()} />}
      {empty && <Typography variant="body2" color="text.secondary" sx={{ px: 2, py: 1 }}>{isRoot ? 'No documents in this target yet.' : 'This folder is empty.'}</Typography>}
      <List component="div" disablePadding sx={{ px: 0.75 }}>
        {[...ordered, ...extras].map((row) => {
          const dir = isDirectory(row)
          const name = nameOf(row.path)
          const current = !dir && (row.file_id ? row.file_id === fileId : name === virtual)
          const title = dir ? name : row.title || name
          return <ListItemButton component="button" key={row.path} data-entry={row.path} sx={{ ...rowSx, width: '100%' }} selected={current}
            aria-current={current ? 'true' : undefined} onClick={() => current ? reader.current?.focus({ preventScroll: true }) : dir ? openFolder(row.path) : openFile(row)}>
            {dir ? <FolderOutlined sx={iconSx} /> : <DescriptionOutlined sx={iconSx} />}
            <Box sx={{ minWidth: 0, textAlign: 'left', overflowWrap: 'anywhere' }}>
              <Typography variant="body2" sx={{ fontWeight: current ? 700 : 500 }}>{title}</Typography>
              {title !== name && <Typography variant="caption" color="text.secondary">{name}</Typography>}
            </Box>
          </ListItemButton>
        })}
      </List>
      {filePages && filesQ.hasNextPage && <Box sx={moreSx}>
        {filesQ.isFetchNextPageError && <Typography role="alert" variant="caption" color="error">Could not load more files. Try again.</Typography>}
        <Button size="small" fullWidth sx={{ minHeight: 44, '&[aria-disabled="true"]': { color: 'text.disabled' } }} aria-disabled={filesQ.isFetching}
        onClick={(event) => more('folders', event.currentTarget)}>{filesQ.isFetchingNextPage ? 'Loading files…' : 'Load more files'}</Button></Box>}
      {!filesQ.hasNextPage && filePages?.at(-1)?.more && <Alert severity="warning">The remaining files could not be loaded.</Alert>}
    </Box>}

    <Box component="section" aria-label="Document reader" ref={reader} tabIndex={-1} sx={{ ...scrollSx, bgcolor: 'background.default',
      display: { xs: reading ? 'block' : 'none', lg: 'block' } }}>
      {reading && <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 0.5,
        position: 'sticky', top: 0, zIndex: 1, px: { xs: 1.5, md: 3 }, py: 0.75, bgcolor: 'background.paper', borderBottom: 1, borderColor: 'divider' }}>
        <Button size="small" startIcon={<ArrowBack />} onClick={onBackToResults ?? (() => openFolder(folder))} sx={{ display: { lg: 'none' }, minHeight: 44 }}>
          {onBackToResults ? 'Back to results' : 'Files'}
        </Button>
        <Typography variant="caption" color="text.secondary" sx={{ overflowWrap: 'anywhere' }}>
          {doc ? `${host} / ${doc.path.slice(root.length)}` : 'Intel document'}
        </Typography>
        {doc && <Button size="small" startIcon={<LinkOutlined />} sx={{ minHeight: 44 }} onClick={async () => {
          try {
            await navigator.clipboard.writeText(new URL(docLink, window.location.origin).href)
            setCopy({ link: docLink, message: 'Link copied' })
          } catch { setCopy({ link: docLink, message: 'Could not copy; use the address bar.' }) }
        }}>Copy link</Button>}
        {copy?.link === docLink && <Typography variant="caption" role="status">{copy.message}</Typography>}
      </Stack>}
      <Box sx={{ mx: 'auto', maxWidth: '83ch', px: { xs: 2, md: 4 }, py: { xs: 2, md: 3.5 }, overflowWrap: 'anywhere' }}>
        {!target && <Empty title="Browse Intel" detail="Choose a target to explore its folders and documents. No search needed." />}
        {target && !reading && (preview ? <Stack spacing={1.5}>
          <Typography sx={titleSx}>Target overview · README preview</Typography>
          <Typography component="h2" variant="h5">{host}</Typography>
          <MarkdownView markdown={preview} options={{ inertLinks: true }} fontSize={16} />
          <Button size="small" sx={{ alignSelf: 'flex-start' }} onClick={() => select({ target, document: READ_ME })}>Open full README</Button>
        </Stack> : <Empty title={filesQ.isPending ? 'Opening Intel…' : 'Choose a document'} detail="Browse folders and open a file to read it here." />)}
        {reading && read.isPending && <Loading label="Loading document" />}
        {reading && read.isError && <Failure label={doc ? 'Could not load more of this document.' : 'This document is unavailable in this scope.'}
          retry={() => void (doc && read.isFetchNextPageError ? read.fetchNextPage() : read.refetch())} />}
        {reading && doc && <Stack spacing={2}>
          {line && selected && <Button size="small" sx={{ alignSelf: 'flex-start' }} onClick={() => select({ ...selected, line: undefined })}>Read from start</Button>}
          {!line && /\.md$/i.test(doc.path) && doc.bytes !== 0
            ? <MarkdownView markdown={lines.map(([, text]) => text).join('\n')} options={{ inertLinks: true }} fontSize={16} />
            : <>
              <Typography component="h2" variant="h5">{doc.title || nameOf(doc.path)}</Typography>
              {lines.length ? <IntelLines lines={lines} marked={line ? [line] : []} />
                : <Typography color="text.secondary">{line ? 'No text at the requested line.' : 'This document is blank.'}</Typography>}
            </>}
          {mixed ? <Failure label="The document changed while loading. Only the first part is shown." retry={() => void read.refetch()} />
            : read.hasNextPage && <Button sx={{ alignSelf: 'flex-start' }} disabled={read.isFetching} onClick={() => void read.fetchNextPage()}>Continue reading</Button>}
          {!read.hasNextPage && read.data?.pages.at(-1)?.more && <Alert severity="warning">The remaining text could not be loaded.</Alert>}
        </Stack>}
      </Box>
    </Box>
  </Box>
}
