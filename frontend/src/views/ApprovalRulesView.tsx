import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, IconButton, MenuItem,
  Stack, Switch, TextField, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { WrapCell } from '../components/NameCell'
import { api, type ApprovalRule, type NewApprovalRule } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

const TYPE = { string: 'Text', regex: 'Regular expression', argv_prefix: 'Command' } as const
const EFFECT = { require: 'Wait for a person', deny: 'Refuse' } as const
const HINT = {
  string: 'Any part of the call: the tool name, then its arguments as JSON.',
  regex: 'RE2 syntax, searched for in the call. No lookaround or backreferences.',
  argv_prefix: 'How the command starts, such as nmap or git push. Flags are ignored.',
} as const
/** The scope of a rule for every project. No project code can be empty. */
const SITE = ''

function NewRuleDialog({ places, onClose }: { places: string[]; onClose: () => void }) {
  const qc = useQueryClient()
  const [place, setPlace] = useState(places[0])
  const [rule, setRule] = useState<NewApprovalRule>(
    { name: '', pattern_type: 'string', pattern: '', effect: 'require' })
  const create = useMutation({
    mutationFn: () => api.createApprovalRule(rule, place === SITE ? null : place),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['approval-rules'] }); onClose() },
  })
  const set = (v: Partial<NewApprovalRule>) => setRule((r) => ({ ...r, ...v }))
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>New approval rule</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {create.error && <Alert severity="error">{create.error.message}</Alert>}
          <TextField label="Name" size="small" autoFocus value={rule.name}
            onChange={(e) => set({ name: e.target.value })} />
          <TextField select label="Applies to" size="small" value={place}
            onChange={(e) => setPlace(e.target.value)}>
            {places.map((p) => (
              <MenuItem key={p} value={p}>{p === SITE ? 'Every project' : p}</MenuItem>
            ))}
          </TextField>
          <TextField select label="When a call matches" size="small" value={rule.effect}
            onChange={(e) => set({ effect: e.target.value as NewApprovalRule['effect'] })}>
            {Object.entries(EFFECT).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
          </TextField>
          <TextField select label="Match by" size="small" value={rule.pattern_type}
            onChange={(e) => set({
              pattern_type: e.target.value as NewApprovalRule['pattern_type'] })}>
            {Object.entries(TYPE).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
          </TextField>
          <TextField label="Pattern" size="small" value={rule.pattern}
            helperText={HINT[rule.pattern_type]}
            onChange={(e) => set({ pattern: e.target.value })} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" onClick={() => create.mutate()}
          disabled={create.isPending || !rule.name.trim() || !rule.pattern.trim()}>
          Create
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** The rules that hold or refuse the agent's calls: a project's own and the
 *  site-wide ones, which only a site admin changes. The server decides. */
export function ApprovalRulesView({ project }: { project: string | null }) {
  const qc = useQueryClient()
  const { me, isAdmin } = useAuth()
  const [adding, setAdding] = useState(false)
  const list = useQuery({
    queryKey: ['approval-rules', project],
    queryFn: () => api.approvalRules(project),
  })
  const done = { onSettled: () => void qc.invalidateQueries({ queryKey: ['approval-rules'] }) }
  const toggle = useMutation({ ...done,
    mutationFn: (v: { id: number; on: boolean }) => api.switchApprovalRule(v.id, v.on) })
  const remove = useMutation({ ...done, mutationFn: (id: number) => api.deleteApprovalRule(id) })
  const failed = toggle.error ?? remove.error
  const busy = toggle.isPending || remove.isPending
  const { mutate: turn } = toggle
  const { mutate: drop } = remove

  const places = [
    ...(project ? [project] : Object.keys(me?.projects ?? {}).sort()).filter(isAdmin),
    ...(me?.user.is_site_admin ? [SITE] : []),
  ]

  const columns = useMemo<ColumnDef<ApprovalRule>[]>(() => [
    { field: 'name', headerName: 'Rule', flex: 1, minWidth: 140,
      renderCell: ({ row: r }) => <WrapCell text={r.name} /> },
    { field: 'project_code', headerName: 'Applies to', width: 120,
      valueGetter: (_v, r) => r.project_code ?? 'Every project' },
    { field: 'effect', headerName: 'Action', width: 145,
      valueGetter: (_v, r) => EFFECT[r.effect],
      renderCell: ({ row: r }) => (
        <Box component="span" sx={{ color: r.effect === 'deny' ? neon.red : neon.orange }}>
          {EFFECT[r.effect]}
        </Box>
      ) },
    { field: 'pattern_type', headerName: 'Match by', width: 150,
      valueGetter: (_v, r) => TYPE[r.pattern_type] ?? r.pattern_type },
    { field: 'pattern', headerName: 'Pattern', flex: 1, minWidth: 160,
      renderCell: ({ row: r }) => (
        <Box sx={{ fontFamily: `'Share Tech Mono', monospace` }}><WrapCell text={r.pattern} /></Box>
      ) },
    { field: 'problem', headerName: 'Problem', flex: 1, minWidth: 200,
      renderCell: ({ row: r }) => (r.problem ? (
        <Box sx={{ color: neon.red }}>
          <WrapCell text={r.problem + (r.enabled ? '. Every call waits while this rule is on.' : '')} />
        </Box>
      ) : '') },
    { field: 'enabled', headerName: 'On', width: 70,
      valueGetter: (_v, r) => (r.enabled ? 'on' : 'off'),
      renderCell: ({ row: r }) => (r.can_edit ? (
        <Switch size="small" checked={r.enabled}
          disabled={busy || (!!r.problem && !r.enabled)}
          slotProps={{ input: { 'aria-label': `Rule ${r.name} is on` } }}
          onClick={(e) => e.stopPropagation()}
          onChange={(e) => turn({ id: r.id, on: e.target.checked })} />
      ) : r.enabled ? 'on' : 'off') },
    { field: 'created_by', headerName: 'Written by', width: 115 },
    { field: 'id', headerName: 'Delete', width: 90, sortable: false,
      renderCell: ({ row: r }) => (r.can_edit ? (
        <Tooltip title="Delete this rule">
          <IconButton size="small" disabled={busy} aria-label={`Delete rule ${r.name}`}
            onClick={(e) => {
              e.stopPropagation()
              if (window.confirm(`Delete the rule "${r.name}"? Calls it held or refused may then run.`)) drop(r.id)
            }}>
            <DeleteIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      ) : '') },
  ], [busy, turn, drop])

  const rows = list.data ?? []
  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {failed && <Alert severity="error">{failed.message}</Alert>}
      <Typography sx={{ fontSize: 12, color: neon.muted, px: 1.5, py: 1 }}>
        A matching call by the agent waits under AI, Waiting Approvals, or is refused. Auto-approve
        releases a call that waits, never one that is refused.
        A site admin changes the rules for every project.
      </Typography>
      <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="approval-rules"
        loading={list.isLoading} error={list.error}
        initialSort={{ field: 'name', sort: 'asc' }}
        note={rows.length ? undefined : 'No approval rules.'}
        extraActions={places.length > 0 && (
          <Button size="small" variant="outlined" onClick={() => setAdding(true)}>New rule</Button>
        )} />
      {adding && <NewRuleDialog places={places} onClose={() => setAdding(false)} />}
    </Box>
  )
}
