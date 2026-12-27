import { useCallback, useMemo, useState } from 'react'
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle,
  Stack, Tooltip, Typography } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { api, type WaitingApproval } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

const SOURCE = { session: 'Agentic session', mission: 'Task', chat: 'Chat',
  tool: 'MCP or Slack', proof: 'Validation' } as const

/** What is being asked, in a sentence rather than the gate's own record. */
function asks(a: WaitingApproval): string {
  if (a.tool_name === 'start_agentic_session') return 'Start agentic testing'
  if (a.tool_name === 'run_poc_script') return 'Run a proof script'
  return a.tool_name
}

/** Everything waiting for a person, on every project the reader can see.
 *  Decisions are checked per row by the server: the `user` role on that
 *  row's project. */
export function ApprovalsView({ threads }: { /** Only what these AI threads asked. */ threads?: number[] }) {
  const qc = useQueryClient()
  const [picked, setPicked] = useState<number[]>([])
  const [refused, setRefused] = useState<string | null>(null)
  const [reading, setReading] = useState<WaitingApproval | null>(null)
  const waiting = useQuery({
    queryKey: ['approvals', 'waiting'],
    queryFn: () => api.waitingApprovals(),
    refetchInterval: 5000,
  })
  const rows = useMemo(() => (waiting.data ?? []).filter((a) =>
    !threads || threads.includes(a.session_id ?? 0)), [waiting.data, threads])
  const decide = useMutation({
    mutationFn: (v: { ids: number[]; decision: 'approve' | 'deny' }) =>
      api.decideApprovals(v.ids, v.decision),
    onSuccess: (r) => {
      const failed = r.results.filter((x) => !x.ok)
      setRefused(failed.length
        ? `${failed.length} not decided: ${[...new Set(failed.map((x) => x.error))].join(', ')}.`
        : null)
    },
    // Refetched whatever happened: a row somebody else decided has to go.
    onSettled: () => void qc.invalidateQueries({ queryKey: ['approvals'] }),
  })
  const onSelection = useCallback((ids: number[]) => setPicked(ids), [])
  const { mutate, isPending } = decide

  // Only what is still waiting and this reader may decide.
  const chosen = useMemo(() => {
    const may = new Set(rows.filter((r) => r.can_decide).map((r) => r.id))
    return picked.filter((id) => may.has(id))
  }, [picked, rows])

  const columns = useMemo<ColumnDef<WaitingApproval>[]>(() => [
    ...(threads ? [] : [{ field: 'project_code', headerName: 'Project', width: 100 }]),
    { field: 'title', headerName: 'From', width: 160,
      renderCell: ({ row: a }) => a.title ?? SOURCE[a.source] },
    { field: 'tool_name', headerName: 'Asks to', width: 230,
      renderCell: ({ row: a }) => (a.tool_name === 'run_poc_script' ? (
        <>
          {asks(a)}
          <Button size="small" sx={{ ml: 0.5, minWidth: 0 }}
            onClick={(e) => { e.stopPropagation(); setReading(a) }}>Read it</Button>
        </>
      ) : asks(a)) },
    { field: 'preview', headerName: 'What it would do', flex: 1, minWidth: 200,
      renderCell: ({ row: a }) => (
        <Box sx={{ whiteSpace: 'pre-line', fontSize: 11.5 }}>{a.preview ?? ''}</Box>
      ) },
    { field: 'subject', headerName: 'Exactly', flex: 1, minWidth: 160,
      renderCell: ({ row: a }) => (
        <Tooltip title={a.subject}>
          <Box component="span" sx={{ fontFamily: 'monospace', fontSize: 11.5, overflow: 'hidden',
                                      textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {a.subject.replace(`${a.tool_name} `, '')}
          </Box>
        </Tooltip>
      ) },
    { field: 'rule_name', headerName: 'Held by', width: 135,
      renderCell: ({ row: a }) => a.rule_name
        ?? (a.tool_name === 'start_agentic_session' ? 'standing order' : 'Require Approval') },
    { field: 'requested_at', headerName: 'Waiting since', width: 170,
      renderCell: ({ row: a }) => (a.requested_at ? new Date(a.requested_at).toLocaleString() : '') },
    { field: 'id', headerName: 'Decide', width: 170, sortable: false,
      renderCell: ({ row: a }) => (a.can_decide ? (
        <Stack direction="row" spacing={0.5} onClick={(e) => e.stopPropagation()}>
          <Button size="small" color="success" disabled={isPending}
            onClick={() => mutate({ ids: [a.id], decision: 'approve' })}>Approve</Button>
          <Button size="small" color="error" disabled={isPending}
            onClick={() => mutate({ ids: [a.id], decision: 'deny' })}>Deny</Button>
        </Stack>
      ) : <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
        {{ user: 'read only', admin: 'needs a project admin', site: 'needs a site admin' }[a.min_role]}
      </Typography>) },
  ], [mutate, isPending, threads])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {decide.error && <Alert severity="error">{decide.error.message}</Alert>}
      {refused && <Alert severity="warning" onClose={() => setRefused(null)}>{refused}</Alert>}
      <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="waiting-approvals"
        loading={waiting.isLoading} error={waiting.error} selectable
        onSelectionChange={onSelection}
        initialSort={{ field: 'requested_at', sort: 'asc' }}
        note={rows.length ? undefined : 'Nothing is waiting for approval.'}
        extraActions={<>
          <Button size="small" variant="outlined" color="success"
            disabled={!chosen.length || isPending}
            onClick={() => mutate({ ids: chosen, decision: 'approve' })}>
            Approve selected{chosen.length ? ` (${chosen.length})` : ''}
          </Button>
          <Button size="small" variant="outlined" color="error"
            disabled={!chosen.length || isPending}
            onClick={() => mutate({ ids: chosen, decision: 'deny' })}>
            Deny selected{chosen.length ? ` (${chosen.length})` : ''}
          </Button>
        </>} />
      {reading && (
        <Dialog open onClose={() => setReading(null)} maxWidth="md" fullWidth>
          <DialogTitle sx={{ fontSize: 14 }}>{reading.subject.replace('run_poc_script ', '')}</DialogTitle>
          <DialogContent>
            <Box component="pre" sx={{ fontSize: 11.5, whiteSpace: 'pre-wrap', wordBreak: 'break-all', m: 0 }}>
              {reading.command}
            </Box>
          </DialogContent>
          <DialogActions>
            <Button size="small" onClick={() => setReading(null)}>Close</Button>
            {reading.can_decide && (['approve', 'deny'] as const).map((d) => (
              <Button key={d} size="small" color={d === 'approve' ? 'success' : 'error'}
                disabled={isPending}
                onClick={() => { mutate({ ids: [reading.id], decision: d }); setReading(null) }}>
                {d === 'approve' ? 'Approve and run' : 'Deny'}
              </Button>
            ))}
          </DialogActions>
        </Dialog>
      )}
    </Box>
  )
}
