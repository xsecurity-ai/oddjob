import { useCallback, useMemo, useState } from 'react'
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Link, MenuItem,
  Stack, TextField, Tooltip, Typography } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { QuestionBox } from '../components/QuestionBox'
import { api, type WaitingApproval } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { push } from '../lib/route'
import { neon } from '../theme'

const SOURCE = { session: 'Task', mission: 'Task', chat: 'Chat',
  tool: 'MCP or Slack', proof: 'Validation' } as const

/** What is being asked, in a sentence rather than the gate's own record. */
function asks(a: WaitingApproval): string {
  if (a.tool_name === 'start_agentic_session') return 'Start agentic testing'
  if (a.tool_name === 'run_poc_script') return 'Run a proof script'
  return a.tool_name
}

/** A start is decided once, and a proof script is read each time. */
const allowable = (a: WaitingApproval) => a.task_id !== null && !!a.task_open
  && a.tool_name !== 'start_agentic_session' && a.tool_name !== 'run_poc_script'

function outcome(a: WaitingApproval): string {
  const by = a.decided_by === 'rule' ? `by the rule ${a.rule_name ?? '(deleted)'}`
    : a.decided_by === 'auto' ? `automatically (${a.decided_by_user ?? '?'})`
      : a.decided_by ? `by ${a.decided_by_user ?? a.decided_by}` : ''
  return `${a.status[0].toUpperCase()}${a.status.slice(1)} ${by}`
    + (a.decided_at ? `, ${new Date(a.decided_at).toLocaleString()}` : '')
}

/** Everything waiting for a person, on every project the reader can see, or
 *  with `task` what that one task asked, decided or not. Decisions are checked
 *  per row by the server: the `user` role on that row's project. */
export function ApprovalsView({ task }: { task?: { project: string; id: number } }) {
  const qc = useQueryClient()
  const [picked, setPicked] = useState<number[]>([])
  const [refused, setRefused] = useState<string | null>(null)
  const [reading, setReading] = useState<WaitingApproval | null>(null)
  const waiting = useQuery({
    queryKey: ['approvals', 'waiting'],
    queryFn: () => api.waitingApprovals(),
    refetchInterval: 5000,
  })
  // A task's own are on its page, above the tabs.
  const questions = useQuery({
    queryKey: ['approvals', 'questions'], queryFn: () => api.questions(),
    refetchInterval: 5000, enabled: !task,
  })
  const [only, setOnly] = useState('')
  const id = task?.id
  const own = useQuery({
    queryKey: ['approvals', 'task', task?.project, id],
    queryFn: () => api.taskApprovals(task!.project, id!),
    enabled: !!task, refetchInterval: 5000,
  })
  const tasks = useMemo(() => [...new Map((waiting.data ?? []).filter((a) => a.task_id !== null)
    .map((a) => [a.task_id!, a] as const)).values()], [waiting.data])
  const rows = useMemo<WaitingApproval[]>(() => {
    const want = id ?? (only && tasks.some((a) => String(a.task_id) === only) ? Number(only) : null)
    const now = (waiting.data ?? []).filter((a) => want === null || a.task_id === want)
    const past = (own.data ?? []).filter((a) => a.status !== 'pending').map((a) => ({
      ...a, project_code: null, source: 'mission' as const, source_id: a.task_id, title: null,
      can_decide: false }))
    // One just decided may still be among those that wait.
    const settled = new Set(past.map((a) => a.id))
    return [...now.filter((a) => !settled.has(a.id)), ...past]
  }, [waiting.data, own.data, tasks, id, only])
  const decide = useMutation({
    mutationFn: async (v: { ids: number[]; decision: 'approve' | 'deny'; forTask?: string }) => {
      if (!v.forTask) return api.decideApprovals(v.ids, v.decision)
      await api.allowForTask(v.forTask, v.ids[0])
      return { results: [] }
    },
    onSuccess: (r) => {
      const failed = r.results.filter((x) => !x.ok)
      setRefused(failed.length
        ? `${failed.length} not decided: ${[...new Set(failed.map((x) => x.error))].join(', ')}.`
        : null)
    },
    // Refetched whatever happened: a row somebody else decided has to go.
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['approvals'] })
      void qc.invalidateQueries({ queryKey: ['approval-rules'] })
      void qc.invalidateQueries({ queryKey: ['agent-missions'] })
    },
  })
  const onSelection = useCallback((ids: number[]) => setPicked(ids), [])
  const { mutate, isPending } = decide

  // Only what is still waiting and this reader may decide.
  const chosen = useMemo(() => {
    const may = new Set(rows.filter((r) => r.can_decide).map((r) => r.id))
    return picked.filter((id) => may.has(id))
  }, [picked, rows])

  const columns = useMemo<ColumnDef<WaitingApproval>[]>(() => [
    ...(id !== undefined ? [] : [
      { field: 'project_code', headerName: 'Project', width: 90 },
      { field: 'title', headerName: 'From', width: 180,
        valueGetter: (_v, a) => a.task_name ?? a.title ?? SOURCE[a.source],
        renderCell: ({ row: a }) => (a.task_id === null || !a.project_code
          ? a.title ?? SOURCE[a.source] : (
            <Link component="button" underline="hover" title={`${a.task_name} (task ${a.task_id})`}
              onClick={(e) => { e.stopPropagation(); push({ view: 'aitasks', project: a.project_code, aitask: a.task_id! }) }}
              sx={{ font: 'inherit', textAlign: 'left', maxWidth: '100%', overflow: 'hidden',
                    textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.task_name}</Link>
          )) },
      { field: 'task_scope', headerName: 'Scope', width: 150 },
    ] satisfies ColumnDef<WaitingApproval>[]),
    { field: 'tool_name', headerName: 'Asks to', width: 180,
      renderCell: ({ row: a }) => (a.tool_name === 'run_poc_script' ? (
        <>
          {asks(a)}
          <Button size="small" sx={{ ml: 0.5, minWidth: 0 }}
            onClick={(e) => { e.stopPropagation(); setReading(a) }}>Read it</Button>
        </>
      ) : asks(a)) },
    { field: 'preview', headerName: 'What it would do', flex: 1, minWidth: 140,
      renderCell: ({ row: a }) => (
        <Box sx={{ whiteSpace: 'pre-line', fontSize: 11.5 }}>{a.preview ?? ''}</Box>
      ) },
    { field: 'subject', headerName: 'Exactly', flex: 1, minWidth: 130,
      renderCell: ({ row: a }) => (
        <Tooltip title={a.subject}>
          <Box component="span" sx={{ fontFamily: 'monospace', fontSize: 11.5, overflow: 'hidden',
                                      textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {a.subject.replace(`${a.tool_name} `, '')}
          </Box>
        </Tooltip>
      ) },
    { field: 'id', headerName: id === undefined ? 'Decide' : 'Decision', width: 365, sortable: false,
      renderCell: ({ row: a }) => (a.can_decide ? (
        <Stack direction="row" spacing={0.5} onClick={(e) => e.stopPropagation()}>
          <Button size="small" color="success" disabled={isPending}
            onClick={() => mutate({ ids: [a.id], decision: 'approve' })}>Approve</Button>
          <Button size="small" color="error" disabled={isPending}
            onClick={() => mutate({ ids: [a.id], decision: 'deny' })}>Deny</Button>
          {allowable(a) && a.project_code && (
            <Tooltip describeChild title={'Approve it, and let this task make calls like it without '
              + 'asking until the task ends. Listed under Approval Rules.'}>
              <Button size="small" disabled={isPending}
                onClick={() => mutate({ ids: [a.id], decision: 'approve', forTask: a.project_code! })}>
                Allow for this task</Button>
            </Tooltip>
          )}
        </Stack>
      ) : a.status !== 'pending' ? outcome(a) : <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
        {{ user: 'read only', admin: 'needs a project admin', site: 'needs a site admin' }[a.min_role]}
      </Typography>) },
    { field: 'rule_name', headerName: 'Held by', width: 135,
      renderCell: ({ row: a }) => a.rule_name
        ?? (a.tool_name === 'start_agentic_session' ? 'standing order' : 'Require Approval') },
    { field: 'requested_at', headerName: id === undefined ? 'Waiting since' : 'Asked', width: 170,
      renderCell: ({ row: a }) => (a.requested_at ? new Date(a.requested_at).toLocaleString() : '') },
  ], [mutate, isPending, id])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {decide.error && <Alert severity="error">{decide.error.message}</Alert>}
      {questions.error && <Alert severity="error">{questions.error.message}</Alert>}
      {!task && !!questions.data?.length && (
        <Stack spacing={1} sx={{ mb: 1, maxHeight: '50%', overflow: 'auto', flexShrink: 0 }}>
          {questions.data.map((q) => <QuestionBox key={q.id} q={q} named />)}
        </Stack>
      )}
      {refused && <Alert severity="warning" onClose={() => setRefused(null)}>{refused}</Alert>}
      <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="waiting-approvals"
        loading={waiting.isLoading || own.isLoading} error={waiting.error ?? own.error} selectable
        onSelectionChange={onSelection}
        initialSort={{ field: 'requested_at', sort: task ? 'desc' : 'asc' }}
        note={rows.length ? undefined : task ? 'It has asked for nothing.' : 'Nothing is waiting for approval.'}
        extraActions={<>
          {!task && tasks.length > 0 && (
            <TextField select size="small" label="Task" value={tasks.some((a) => String(a.task_id) === only) ? only : ''}
              onChange={(e) => setOnly(e.target.value)} sx={{ minWidth: 160, maxWidth: 320 }}>
              <MenuItem value="">All</MenuItem>
              {tasks.map((a) => <MenuItem key={a.task_id} value={String(a.task_id)}>
                #{a.task_id} {a.task_scope}: {a.task_name?.slice(0, 60)}</MenuItem>)}
            </TextField>
          )}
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
