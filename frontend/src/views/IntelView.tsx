import { useRef, useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Box, Button, Checkbox, FormControlLabel, FormLabel, MenuItem, Paper, Radio, RadioGroup, Stack, Tab, Tabs, TextField, Typography } from '@mui/material'
import { canShowIntelPages, intelApi, intelNextPage, type IntelFind, type IntelGrep, type IntelHit } from '../lib/intel'
import type { Route } from '../lib/route'
import { IntelLibrary } from '../components/IntelLibrary'
import { IntelLines } from '../components/IntelText'

type Search = { project?: string } & ({ kind: 'find'; filters: IntelFind } | { kind: 'grep'; filters: IntelGrep })

function Results({ search, onOpen }: { search: Search; onOpen: (file: IntelHit, line?: number) => void }) {
  const q = useInfiniteQuery({
    queryKey: ['intel', 'search', search],
    queryFn: ({ pageParam, signal }) => search.kind === 'find'
      ? intelApi.find(search.filters, search.project, pageParam, signal)
      : intelApi.grep(search.filters, search.project, pageParam, signal),
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false,
  })
  const pages = canShowIntelPages(q) ? q.data?.pages : undefined
  const hits = pages?.flatMap((p) => p.items) ?? []
  return <Stack spacing={1}>
    <Typography variant="subtitle2">Search results · {search.project || 'All visible projects'}</Typography>
    {q.isPending && <Typography role="status">Searching Intel…</Typography>}
    {q.error && <Alert severity="error" action={<Button onClick={() => void q.refetch()}>Retry</Button>}>{q.error.message}</Alert>}
    {q.isSuccess && hits.length === 0 && !q.hasNextPage && <Typography>No matching Intel files.</Typography>}
    {hits.map((file, i) => <Paper variant="outlined" key={`${file.file_id}:${i}`} sx={{ p: 1.5, overflowWrap: 'anywhere' }}>
      <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, alignItems: 'baseline' }}>
        <Button size="small" sx={{ textAlign: 'left', textTransform: 'none' }} onClick={() => onOpen(file, file.matching_lines?.[0])}>{file.title || file.path}</Button>
        <Typography variant="caption" color="text.secondary">{file.host} · target #{file.target_id} · {file.projects?.join(', ')}</Typography>
      </Stack>
      <Typography variant="body2">{file.path}</Typography>
      {file.summary && <Typography variant="body2" color="text.secondary">{file.summary}</Typography>}
      {!!file.lines?.length && <IntelLines lines={file.lines} marked={file.matching_lines} onLine={(n) => onOpen(file, n)} />}
      {file.more_in_file && <Typography variant="caption" color="text.secondary">Snippet is partial. Open the file for more.</Typography>}
    </Paper>)}
    {pages && q.hasNextPage && <Button disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>More results</Button>}
    {!q.hasNextPage && pages?.at(-1)?.more && <Alert severity="warning">Results are partial. Narrow the search and try again.</Alert>}
  </Stack>
}

function SearchPanel({ project, active, onOpen }: { project: string | null; active: boolean; onOpen: (file: IntelHit, line?: number) => void }) {
  const [kind, setKind] = useState<Search['kind']>('find')
  const [path, setPath] = useState('/targets')
  const [name, setName] = useState('')
  const [nameGlob, setNameGlob] = useState('')
  const [glob, setGlob] = useState('')
  const [pattern, setPattern] = useState('')
  const [mode, setMode] = useState<IntelGrep['mode']>('fixed')
  const [ignoreCase, setIgnoreCase] = useState(false)
  const [filesOnly, setFilesOnly] = useState(false)
  const [context, setContext] = useState('0')
  const [submitted, setSubmitted] = useState<Search>()
  const scope = project ?? undefined
  const submitName = nameGlob || (name.trim() ? `*${name.trim().replace(/[?*[\]]/g, (ch) => `[${ch}]`)}*` : undefined)
  return <Box role="tabpanel" id={active ? 'intel-search' : undefined} aria-labelledby="intel-search-tab" hidden={!active}
    sx={{ display: active ? 'block' : 'none', flex: 1, minHeight: 0, overflow: 'auto' }}>
    <Stack spacing={2.5} sx={{ mx: 'auto', maxWidth: 1000, p: { xs: 2, md: 3 } }}>
    <Typography component="h2" variant="h6">Search documents</Typography>
    <Box component="form" onSubmit={(event) => {
      event.preventDefault()
      const base = { path: path || '/targets' }
      setSubmitted(kind === 'find' ? { kind, project: scope, filters: { ...base, name: submitName, path_glob: glob || undefined } }
        : { kind, project: scope, filters: { ...base, pattern, mode, ignore_case: ignoreCase, files_only: filesOnly,
          context: Number(context), glob: glob || undefined } })
    }}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1}>
          {kind === 'find'
            ? <TextField fullWidth size="small" label="Filename contains" value={name} onChange={(e) => setName(e.target.value)} />
            : <TextField fullWidth size="small" required label="Text in document" value={pattern} onChange={(e) => setPattern(e.target.value)} />}
          <Button type="submit" variant="contained" disabled={kind === 'grep' && !pattern.length}>Search</Button>
        </Stack>
        <RadioGroup row aria-label="Search by" value={kind} onChange={(e) => setKind(e.target.value as Search['kind'])}>
          <FormControlLabel value="find" control={<Radio size="small" />} label="File names" />
          <FormControlLabel value="grep" control={<Radio size="small" />} label="Document text" />
        </RadioGroup>
        <Box component="details" sx={{ '& summary': { cursor: 'pointer', width: 'fit-content', py: 0.75 } }}>
          <FormLabel component="summary">Search options</FormLabel>
          <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, pt: 1, alignItems: 'center' }}>
          <TextField size="small" label="Search under virtual path" value={path} onChange={(e) => setPath(e.target.value)} sx={{ minWidth: 245 }} />
          {kind === 'find' && <TextField size="small" label="Filename glob (overrides text)" placeholder="*topic*" value={nameGlob} onChange={(e) => setNameGlob(e.target.value)} />}
          <TextField size="small" label="Path glob" value={glob} onChange={(e) => setGlob(e.target.value)} />
          {kind === 'grep' && <>
          <TextField select label="Match mode" size="small" value={mode} onChange={(e) => setMode(e.target.value as IntelGrep['mode'])} sx={{ minWidth: 165 }}>
            <MenuItem value="fixed">Literal substring</MenuItem><MenuItem value="regex">Regular expression</MenuItem>
          </TextField>
          <FormControlLabel label="Ignore case" control={<Checkbox checked={ignoreCase} onChange={(_, v) => setIgnoreCase(v)} />} />
          <FormControlLabel label="Files only" control={<Checkbox checked={filesOnly} onChange={(_, v) => setFilesOnly(v)} />} />
          {!filesOnly && <TextField select label="Context lines" size="small" value={context} onChange={(e) => setContext(e.target.value)} sx={{ minWidth: 125 }}>
            {[0, 1, 2, 3].map((n) => <MenuItem key={n} value={String(n)}>{n}</MenuItem>)}
          </TextField>}
          </>}
          </Stack>
        </Box>
      </Stack>
    </Box>
    {submitted?.project === scope && submitted && <Results search={submitted} onOpen={onOpen} />}
    </Stack>
  </Box>
}

export function IntelView({ route, onNavigate }: { route: Route; onNavigate: (r: Route) => void }) {
  const result = route.tab === 'intel-result' && !!route.intelBrowse?.file
  const search = route.tab === 'intel-search'
  const resultOrigin = useRef<{ file: number; target: number; line?: number; browse: Route['intelBrowse'] }>(undefined)
  const backToResults = () => {
    const origin = resultOrigin.current
    if (origin && origin.file === route.intelBrowse?.file && origin.target === route.intelBrowse?.target &&
      origin.line === route.intelBrowse?.line) window.history.back()
    else onNavigate({ ...route, tab: 'intel-search', intelBrowse: undefined })
  }
  return <Stack sx={{ flex: 1, minHeight: 0, minWidth: 0, overflow: 'hidden' }}>
    <Stack direction={{ xs: 'column', sm: 'row' }} sx={{ alignItems: { sm: 'end' }, justifyContent: 'space-between',
      flexShrink: 0, px: { xs: 2, md: 3 }, pt: { xs: 1.25, md: 1.75 }, bgcolor: 'background.paper', borderBottom: 1, borderColor: 'divider' }}>
      <Box sx={{ display: 'flex', flexDirection: { xs: 'row', sm: 'column' }, alignItems: { xs: 'baseline', sm: 'flex-start' },
        flexWrap: 'wrap', columnGap: 1.5, pb: { xs: 0, sm: 1.5 }, minWidth: 0, overflowWrap: 'anywhere' }}>
        <Typography component="h1" variant="h5">Intel</Typography>
        <Typography variant="caption" color="text.secondary">{route.project ? `Project · ${route.project}` : 'All visible projects'}</Typography>
      </Box>
      <Tabs value={search || result ? 'search' : 'browse'} aria-label="Intel view" onChange={(_, value) => onNavigate({ ...route,
        tab: value === 'search' ? 'intel-search' : undefined, intelBrowse: result ? resultOrigin.current?.browse : route.intelBrowse })}>
        <Tab id="intel-browse-tab" aria-controls="intel-browse" value="browse" label="Browse" />
        <Tab id="intel-search-tab" aria-controls="intel-search" value="search" label="Search" />
      </Tabs>
    </Stack>
    <IntelLibrary active={!search} route={route} onSelect={(intelBrowse) => onNavigate({ ...route, intelBrowse,
      tab: result && intelBrowse?.file === route.intelBrowse?.file && intelBrowse?.target === route.intelBrowse?.target ? 'intel-result' : undefined })}
      onBackToResults={result ? backToResults : undefined} />
    <SearchPanel project={route.project} active={search} onOpen={(file, line) => {
      resultOrigin.current = { target: file.target_id, file: file.file_id, line, browse: route.intelBrowse }
      onNavigate({ ...route, tab: 'intel-result', intelBrowse: { target: file.target_id, file: file.file_id, line, folder: file.path.replace(/[^/]+$/, '') } })
    }} />
  </Stack>
}
