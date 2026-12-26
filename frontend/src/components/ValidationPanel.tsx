/**
 * Findings that are not vulnerabilities (yet, or at all): the ones waiting
 * for a proof, and the ones a proof disproved.
 */
import { useState } from 'react'
import { Alert, Box, Button, Chip, Dialog, DialogContent, DialogTitle,
  Stack, Tab, Tabs, Tooltip } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type HeldFinding, type HeldState } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { DataTable } from './DataTable'
import { SEVERITY_COLOR } from '../lib/severity'
import { neon, TAB_SX } from '../theme'

export function ValidationButton({ project, canWrite }: {
  project: string | null
  canWrite: boolean
}) {
  const [open, setOpen] = useState(false)
  if (!project) return null
  return (
    <>
      <Tooltip title="Findings waiting to be validated, and ones disproved.">
        <Button size="small" onClick={() => setOpen(true)}>Validation</Button>
      </Tooltip>
      {open && (
        <ValidationDialog project={project} canWrite={canWrite}
          onClose={() => setOpen(false)} />
      )}
    </>
  )
}

function ValidationDialog({ project, canWrite, onClose }: {
  project: string
  canWrite: boolean
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [state, setState] = useState<HeldState>('candidate')
  const [said, setSaid] = useState<string | null>(null)
  const q = useQuery({
    queryKey: ['validation', project, state],
    queryFn: () => api.validation(project, state),
    refetchInterval: 10_000,
  })
  const done = () => {
    void qc.invalidateQueries({ queryKey: ['validation', project] })
    void qc.invalidateQueries({ queryKey: ['vulns'] })
  }
  const publish = useMutation({
    mutationFn: (id: number) => api.publishHeld(project, id),
    onSuccess: () => { setSaid('Published.'); done() },
    onError: (e) => setSaid((e as Error).message),
  })
  const triage = useMutation({
    mutationFn: () => api.triageUntriaged(project),
    onSuccess: (r) => { setSaid(r.note); done() },
    onError: (e) => setSaid((e as Error).message),
  })

  const columns: ColumnDef<HeldFinding>[] = [
    { field: 'severity', headerName: 'Severity', width: 100,
      renderCell: (p) => (
        <Box component="span" sx={{
          color: SEVERITY_COLOR[p.row.severity] ?? neon.muted,
          textTransform: 'uppercase', fontSize: 10, fontWeight: 700 }}>
          {p.row.severity}
        </Box>
      ) },
    { field: 'host', headerName: 'Host', width: 200 },
    { field: 'title', headerName: 'Finding', width: 280 },
    { field: 'scanner', headerName: 'Source', width: 110 },
    { field: 'state', headerName: 'State', width: 150,
      renderCell: (p) => (
        <Chip size="small" label={p.row.state === 'awaiting_approval'
            ? 'waiting for approval' : p.row.state.replace('_', ' ')}
          sx={{ height: 18, fontSize: 9.5 }} />
      ) },
    { field: 'reason', headerName: 'Why', width: 320 },
    { field: 'evidence', headerName: 'Evidence', width: 320 },
    ...(canWrite ? [{
      field: 'id', headerName: '', width: 130, sortable: false,
      renderCell: (p: { row: HeldFinding }) => (
        <Button size="small" disabled={publish.isPending}
          onClick={(e) => { e.stopPropagation(); publish.mutate(p.row.id) }}>
          Publish anyway
        </Button>
      ),
    } as ColumnDef<HeldFinding>] : []),
  ]
  const d = q.data
  const waiting = d && state === 'candidate' && d.total > 0
    ? [!d.model_configured && 'no model is configured',
       !d.ghost_online && 'no Ghost that can run a script is online']
      .filter(Boolean).join('; ')
    : ''

  return (
    <Dialog open onClose={onClose} maxWidth="xl" fullWidth>
      <DialogTitle sx={{ color: neon.cyan, pb: 0 }}>
        Validation
        <Tabs value={state}
          onChange={(_, v: HeldState) => { setState(v); setSaid(null) }} sx={TAB_SX}>
          <Tab value="candidate" label={`Waiting (${
            (d?.counts.candidate ?? 0) + (d?.counts.validating ?? 0)
            + (d?.counts.awaiting_approval ?? 0)})`} />
          <Tab value="false_positive"
            label={`False positives (${d?.counts.false_positive ?? 0})`} />
        </Tabs>
      </DialogTitle>
      <DialogContent sx={{ height: '70vh', display: 'flex',
                           flexDirection: 'column', p: 1 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', px: 1 }}>
          {canWrite && (
            <Button size="small" disabled={triage.isPending}
              onClick={() => triage.mutate()}>Triage untriaged</Button>
          )}
          {d && d.triage_queued > 0 && (
            <Box sx={{ fontSize: 11, color: neon.muted }}>
              {d.triage_queued} waiting for AI triage
            </Box>
          )}
        </Stack>
        {d && (
          <Alert severity="info" sx={{ fontSize: 12, mb: 0.5 }}>
            {d.approval_mode === 'all'
              ? 'Every proof script waits for a person to approve it in Waiting Approvals. '
              : 'Read-only proof scripts run automatically. Anything that could change data waits for a person in Waiting Approvals. '}
            An unanswered request is published as could not validate after {d.approval_days} days.
            {' '}To change this: Site Config, Agent, "Proof scripts".
          </Alert>
        )}
        {waiting && <Alert severity="warning" sx={{ fontSize: 12 }}>
          Nothing is being validated: {waiting}. Held findings are published as
          unvalidated after a grace period.</Alert>}
        {said && <Alert severity="info" sx={{ fontSize: 12 }}>{said}</Alert>}
        <DataTable
          rows={d?.items ?? []}
          columns={columns as ColumnDef[]}
          loading={q.isLoading}
          error={q.error as Error | null}
          tableId="validation"
          note={d && d.total > d.items.length
            ? `first ${d.items.length} of ${d.total}, worst first` : undefined}
        />
      </DialogContent>
    </Dialog>
  )
}
