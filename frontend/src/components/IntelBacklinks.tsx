import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Button, Stack, Typography } from '@mui/material'
import { intelApi, intelNextPage, openTargetIntel } from '../lib/intel'

export function IntelBacklinks({ target, finding, project, onFollow }: {
  target: number; finding: number; project: string; onFollow: () => void
}) {
  const q = useInfiniteQuery({
    queryKey: ['intel', 'backlinks', project, target, finding],
    queryFn: ({ pageParam, signal }) => intelApi.backlinks(target, finding, project, pageParam, signal),
    initialPageParam: undefined as string | undefined, getNextPageParam: intelNextPage, retry: false,
  })
  const links = q.data?.pages.flatMap((p) => p.items) ?? []
  return <Stack spacing={0.5} sx={{ alignItems: 'flex-start' }}>
    <Typography variant="subtitle2">Target Intel</Typography>
    <Typography variant="body2" color="text.secondary">Use findings for independently triageable issues and Target Intel for broader target notes.</Typography>
    {q.isPending && <Typography variant="caption" role="status">Looking up Intel references…</Typography>}
    {q.isError && <Alert severity="warning">Could not load Intel references: {q.error.message}</Alert>}
    {q.isSuccess && links.length === 0 && <Typography variant="caption" color="text.secondary">No Intel files link to this finding.</Typography>}
    {(!q.isError || q.isFetchNextPageError) && links.map((file) => <Button size="small" key={file.file_id} sx={{ textAlign: 'left', overflowWrap: 'anywhere' }}
      onClick={() => { openTargetIntel(project, file); onFollow() }}>{file.title || file.path}</Button>)}
    {q.hasNextPage && <Button size="small" disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>More references</Button>}
  </Stack>
}
