import { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Box, Button, Checkbox, Divider, FormControlLabel, MenuItem, Paper, Stack, TextField, Typography } from '@mui/material'
import { intelApi, intelNextPage, openTargetIntel, type IntelFind, type IntelGrep, type IntelHit } from '../lib/intel'
import { IntelLines } from '../components/IntelText'

type Search = { project?: string } & ({ kind: 'find'; filters: IntelFind } | { kind: 'grep'; filters: IntelGrep })

function Results({ search }: { search: Search }) {
  const q = useInfiniteQuery({
    queryKey: ['intel', 'search', search],
    queryFn: ({ pageParam, signal }) => search.kind === 'find'
      ? intelApi.find(search.filters, search.project, pageParam, signal)
      : intelApi.grep(search.filters, search.project, pageParam, signal),
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false,
  })
  const hits = q.data?.pages.flatMap((p) => p.items) ?? []
  const projectFor = (file: IntelHit) => search.project ?? file.projects?.[0]
  const open = (file: IntelHit, line?: number) => {
    const project = projectFor(file)
    if (project) openTargetIntel(project, file, line)
  }
  return <Stack spacing={1}>
    <Typography variant="subtitle2">{search.kind === 'find' ? 'Find' : 'Grep'} results · {search.project || 'All visible projects'}</Typography>
    {q.isPending && <Typography role="status">Searching Intel…</Typography>}
    {q.error && <Alert severity="error" action={<Button onClick={() => void q.refetch()}>Retry</Button>}>{q.error.message}</Alert>}
    {q.isSuccess && hits.length === 0 && !q.hasNextPage && <Typography>No matching Intel files.</Typography>}
    {(!q.isError || q.isFetchNextPageError) && hits.map((file, i) => <Paper variant="outlined" key={`${file.file_id}:${i}`} sx={{ p: 1.5, overflowWrap: 'anywhere' }}>
      <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, alignItems: 'baseline' }}>
        <Button size="small" disabled={!projectFor(file)} onClick={() => open(file, file.matching_lines?.[0])}>{file.title || file.path}</Button>
        <Button size="small" disabled={!projectFor(file)} onClick={() => {
          const project = projectFor(file)
          if (project) openTargetIntel(project, { ...file, file_id: undefined })
        }}>Intel root</Button>
        <Typography variant="caption">{file.host} · target #{file.target_id} · {file.projects?.join(', ')}</Typography>
      </Stack>
      <Typography variant="body2">{file.path}</Typography>
      {file.summary && <Typography variant="body2" color="text.secondary">{file.summary}</Typography>}
      {!!file.lines?.length && <IntelLines lines={file.lines} marked={file.matching_lines} onLine={(n) => open(file, n)} />}
      {file.more_in_file && <Typography variant="caption" color="text.secondary">Snippet is partial. Open the file for more.</Typography>}
    </Paper>)}
    {q.hasNextPage && <Button disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>More results</Button>}
    {!q.hasNextPage && q.data?.pages.at(-1)?.more && <Alert severity="warning">Results are partial. Narrow the search and try again.</Alert>}
  </Stack>
}

export function IntelView({ project }: { project: string | null }) {
  const [kind, setKind] = useState<Search['kind']>('find')
  const [all, setAll] = useState(false)
  const [path, setPath] = useState('/targets')
  const [name, setName] = useState('')
  const [glob, setGlob] = useState('')
  const [pattern, setPattern] = useState('')
  const [mode, setMode] = useState<IntelGrep['mode']>('fixed')
  const [ignoreCase, setIgnoreCase] = useState(false)
  const [filesOnly, setFilesOnly] = useState(false)
  const [context, setContext] = useState('0')
  const [submitted, setSubmitted] = useState<Search>()
  const scope = all ? undefined : project ?? undefined
  return <Stack spacing={2} sx={{ flex: 1, minHeight: 0, overflow: 'auto', p: { xs: 1.5, md: 2.5 } }}>
    <Typography variant="h5">Target Intel</Typography>
    <Typography color="text.secondary">Find files by name or path, or grep their text. A match is not verification; read the supporting lines.</Typography>
    <Box component="form" onSubmit={(event) => {
      event.preventDefault()
      const base = { path: path || '/targets' }
      setSubmitted(kind === 'find' ? { kind, project: scope, filters: { ...base, name: name || undefined, path_glob: glob || undefined } }
        : { kind, project: scope, filters: { ...base, pattern, mode, ignore_case: ignoreCase, files_only: filesOnly,
          context: Number(context), glob: glob || undefined } })
    }}>
      <Stack spacing={1}>
        <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, alignItems: 'center' }}>
          <TextField select size="small" label="Search by" value={kind} onChange={(e) => setKind(e.target.value as Search['kind'])} sx={{ minWidth: 150 }}>
            <MenuItem value="find">Filename / path</MenuItem><MenuItem value="grep">File text</MenuItem>
          </TextField>
          <FormControlLabel label="All visible projects" control={<Checkbox checked={all || !project} disabled={!project} onChange={(_, v) => setAll(v)} />} />
          <Typography variant="caption">Scope: {scope || 'All visible projects'}</Typography>
        </Stack>
        <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}>
          <TextField size="small" label="Search under virtual path" value={path} onChange={(e) => setPath(e.target.value)} sx={{ minWidth: 245 }} />
          {kind === 'find'
            ? <TextField size="small" label="Filename glob" placeholder="*topic*" value={name} onChange={(e) => setName(e.target.value)} />
            : <TextField size="small" required label="Text pattern" value={pattern} onChange={(e) => setPattern(e.target.value)} />}
          <TextField size="small" label="Path glob" value={glob} onChange={(e) => setGlob(e.target.value)} />
          <Button type="submit" variant="contained" disabled={kind === 'grep' && !pattern.length}>{kind === 'find' ? 'Find files' : 'Grep files'}</Button>
        </Stack>
        {kind === 'grep' && <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1, alignItems: 'center' }}>
          <TextField select label="Match mode" size="small" value={mode} onChange={(e) => setMode(e.target.value as IntelGrep['mode'])} sx={{ minWidth: 165 }}>
            <MenuItem value="fixed">Literal substring</MenuItem><MenuItem value="regex">Regular expression</MenuItem>
          </TextField>
          <FormControlLabel label="Ignore case" control={<Checkbox checked={ignoreCase} onChange={(_, v) => setIgnoreCase(v)} />} />
          <FormControlLabel label="Files only" control={<Checkbox checked={filesOnly} onChange={(_, v) => setFilesOnly(v)} />} />
          {!filesOnly && <TextField select label="Context lines" size="small" value={context} onChange={(e) => setContext(e.target.value)} sx={{ minWidth: 125 }}>
            {[0, 1, 2, 3].map((n) => <MenuItem key={n} value={String(n)}>{n}</MenuItem>)}
          </TextField>}
        </Stack>}
      </Stack>
    </Box>
    <Divider />
    {submitted?.project === scope && submitted && <Results search={submitted} />}
  </Stack>
}
