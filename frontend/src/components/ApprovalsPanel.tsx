import { useState } from 'react'
import {
  Box, Button, Chip, Collapse, Stack, Switch, Tooltip, Typography, alpha,
} from '@mui/material'
import GavelIcon from '@mui/icons-material/Gavel'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type ApprovalRow } from '../lib/api'
import { neon } from '../theme'
import { useOptimistic } from '../lib/useOptimistic'

/**
 * The lean operator surface for the interception / approval gate (feat-03).
 *
 * The matcher and the enforcement live server-side (app/agent/gate.py);
 * this is the panel a person uses to see what the gate is HOLDING and to
 * decide it. It sits above a thread's chat so the hold and the
 * conversation that triggered it are in one place.
 *
 * Two controls, deliberately small -- rich rule management is a
 * follow-up:
 *   * a per-thread TURBO switch, which auto-approves this thread's holds
 *     as they come. It never overrides a deny rule; that asymmetry is
 *     enforced where it has to be, in the gate, not here.
 *   * the pending queue: each held action, with Approve / Deny. A
 *     decision is stamped decided_by=human server-side -- the provenance
 *     the whole feature exists to keep.
 *
 * Polled on an interval because a hold appears mid-answer, while the
 * model is mid-turn, not in response to anything this panel did.
 */
export function ApprovalsPanel({ project, thread, turbo }: {
  project: string
  thread: number | null
  turbo: boolean
}) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)

  const pending = useQuery({
    queryKey: ['approvals', project, 'pending'],
    queryFn: () => api.approvals(project, 'pending'),
    // A hold lands while the model is mid-turn; nothing in this panel
    // triggers it, so it is polled rather than invalidated.
    refetchInterval: 5000,
  })

  const decide = useMutation({
    mutationFn: (v: { id: number; decision: 'approve' | 'deny' }) =>
      api.decideApproval(project, v.id, v.decision),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['approvals', project] })
    },
  })

  // Optimistic (`lib/optimistic.ts`): the switch moves on the click.
  // Turbo's value arrives as a prop from the thread, which this panel
  // cannot write into, so the success path waits for the refetch that
  // brings the new prop — the override holds the server's answer until
  // then, rather than dropping back to the stale prop for a moment.
  const opt = useOptimistic()
  const tkey = `approvals:${project}:${thread}:turbo`
  const shownTurbo = opt.value(tkey, turbo)
  const setTurbo = (on: boolean) => {
    if (thread == null) return
    void opt.run({
      key: tkey, next: on, label: `turn turbo ${on ? 'on' : 'off'}`,
      send: () => api.setTurbo(project, thread, on),
      reconcile: (r) => r.turbo,
      onSuccess: () => qc.invalidateQueries({ queryKey: ['agent-sessions', project] }),
    })
  }

  const rows: ApprovalRow[] = pending.data ?? []
  const n = rows.length

  // Nothing to show and nothing to switch: a thread that was never
  // opened has no turbo to toggle, so the bar would be inert.
  if (thread == null && n === 0) return null

  return (
    <Box sx={{ px: 1.5, py: 0.75,
               borderBottom: `1px solid ${alpha(neon.cyan, 0.2)}`,
               background: alpha(n > 0 ? neon.pink : neon.cyan, 0.05) }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <GavelIcon sx={{ fontSize: 16, color: n > 0 ? neon.pink : neon.muted }} />
        <Box
          component="span" role="button"
          onClick={() => setOpen((v) => !v)}
          sx={{ cursor: n > 0 ? 'pointer' : 'default', flexGrow: 1,
                fontSize: 12, color: neon.text }}>
          {n > 0
            ? <>Approval gate — <b>{n}</b> action{n === 1 ? '' : 's'} awaiting
                you{open ? '' : ' (click to review)'}</>
            : <>Approval gate — nothing held</>}
        </Box>
        <Tooltip title="Approves everything the agent asks to do in this thread,
                        deletes and admin changes included, for whoever is
                        asking and within their role. It never overrides a deny
                        rule, and covers this thread only.">
          <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
            <Typography sx={{ fontSize: 11, color: neon.muted }}>
              Turbo{shownTurbo ? ': deletes and admin changes run without asking' : ''}
            </Typography>
            <Switch
              size="small" checked={shownTurbo} disabled={thread == null}
              onChange={(e) => setTurbo(e.target.checked)} />
          </Stack>
        </Tooltip>
      </Stack>

      <Collapse in={open && n > 0}>
        <Stack spacing={0.75} sx={{ mt: 1 }}>
          {rows.map((r) => (
            <Box key={r.id}
              sx={{ p: 1, borderRadius: 1,
                    border: `1px solid ${alpha(neon.pink, 0.3)}` }}>
              <Stack direction="row" spacing={1}
                sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                <Chip size="small" label={r.tool_name}
                  sx={{ fontSize: 10, height: 18 }} />
                {r.rule_name && (
                  <Typography sx={{ fontSize: 10, color: neon.muted }}>
                    held by rule: {r.rule_name}
                  </Typography>
                )}
                <Box sx={{ flexGrow: 1 }} />
                <Button size="small" variant="outlined" color="success"
                  disabled={decide.isPending}
                  onClick={() => decide.mutate({ id: r.id, decision: 'approve' })}>
                  Approve
                </Button>
                <Button size="small" variant="outlined" color="error"
                  disabled={decide.isPending}
                  onClick={() => decide.mutate({ id: r.id, decision: 'deny' })}>
                  Deny
                </Button>
              </Stack>
              <Typography component="pre"
                sx={{ fontSize: 10, color: neon.muted, mt: 0.5, mb: 0,
                      whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                {r.preview ? `${r.preview}\n\n${r.subject}` : r.command || r.subject}
              </Typography>
            </Box>
          ))}
        </Stack>
      </Collapse>
    </Box>
  )
}
