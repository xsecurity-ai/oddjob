import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent,
  DialogTitle, Paper, Stack, Typography,
} from '@mui/material'
import {
  api, ApiError, type AccountRecordingsPage, type RecordingValidation, type SignInTraceAction,
  type SignInTraceStep, type TestAccount,
} from '../lib/api'
import { recordingCaptureSummary } from '../lib/recorder'
import { RecordingTraceDialog } from './RecordingTraceDialog'

const PAGE_SIZE = 20
const validationLabels: Record<RecordingValidation, string> = {
  none: 'Not tested', pending: 'Test pending', passed: 'Passed', failed: 'Failed', unknown: 'Inconclusive',
}
const traceActions: Record<SignInTraceAction, string> = {
  fill: 'Fill a recorded field', click: 'Click a recorded control', submit: 'Submit the sign-in form',
  navigation: 'Open a recorded page', human: 'Pause for a person',
  page: 'Open a recorded page and check for sign-in', check: 'Check for a signed-in marker',
}
const referenceKinds = Object.keys(traceActions) as SignInTraceAction[]

type ReviewDraft = { steps: SignInTraceStep[]; actions: string[] }
type SignInAction =
  | { id: number; kind: 'auto' }
  | { id: number; kind: 'review' }
  | { id: number; kind: 'draft'; draft: ReviewDraft }
  | { id: number; kind: 'test'; draft: ReviewDraft }

const signInActionTitles: Record<SignInAction['kind'], string> = {
  auto: 'Prepare and test sign-in', review: 'Review with agent',
  draft: 'Sign-in draft', test: 'Test reviewed sign-in',
}

// These auto-proposal refusals are static server messages. Later derivation
// errors can interpolate trace selectors or URLs, so do not display them raw.
const safeProposalRefusals = new Set([
  'Only a saved sign-in recording can be used for automatic derivation.',
  'The trace dropped events, so the sign-in sequence may be incomplete.',
  'The trace shows MFA or a one-time code; it cannot be saved as an automatic password sign-in.',
  'At least one edited field has no captured selector.',
  'Could not identify exactly one username field and one password field.',
  'The trace does not contain both ordinary credential values on one sign-in page.',
  'The trace contains no page snapshots to compare before and after sign-in.',
  'The last page snapshot does not show a signed-out to signed-in transition.',
  'The form URL indicates signup, a reset, or another action rather than sign-in.',
  'The recorded request indicates signup, a reset, or a different write rather than sign-in.',
  'The observed action indicates signup, a reset, or another action rather than sign-in.',
  'The clicked control has no sign-in or submit evidence; a later page change is not enough.',
  'Could not identify one observed sign-in button, Enter, or form submission after the credentials.',
  'No signed-out snapshot shows the password form before submission.',
  'Could not choose one new visible signed-in marker absent from the earlier page snapshots.',
])

export function hasReusableSignIn(account: Partial<Pick<TestAccount, 'kind' | 'repeatable' | 'recorded'>>) {
  return account.kind === 'signin' && account.repeatable && account.recorded
}

export function AccountRecordingsDialog({ project, account, requestedId, writable, onClose, onQueued }: {
  project: string
  account: Pick<TestAccount, 'id' | 'label'> & Partial<TestAccount>
  requestedId?: number
  writable: boolean
  onClose: () => void
  onQueued: (recordingId: number, taskId: number) => void
}) {
  const client = useQueryClient()
  const [offset, setOffset] = useState(0)
  const [view, setView] = useState<number | null>(null)
  const [action, setAction] = useState<SignInAction | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<{ id: number; message: string; automaticFallback?: boolean }>()
  const queryKey = ['test-account-recordings', project, account.id, offset] as const
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => api.accountRecordings(project, account.id, PAGE_SIZE, offset, signal),
    gcTime: 0,
    refetchInterval: ({ state }) => state.data?.items.some((row) => row.validation === 'pending') ? 2500 : false,
  })
  // Older servers can ignore the filter. Never offer actions on foreign rows.
  const rows = (query.data?.items ?? []).filter((row) => row.account_id === account.id && row.state === 'done')
  const nextOffset = query.data?.next_offset ?? null
  const canPrepare = writable && account.retired_at === null && account.validation !== 'pending'
  const canActOn = (row: AccountRecordingsPage['items'][number] | undefined) =>
    canPrepare && !busy && row?.has_trace && row.kind === 'signin' && row.validation !== 'pending'
  const canConfirm = canActOn(rows.find((row) => row.id === action?.id))

  const review = async () => {
    if (action?.kind !== 'review' || !canConfirm) return
    const { id } = action
    setBusy(true)
    setFailure(undefined)
    try {
      const { steps } = await api.reviewRecordedSignIn(project, id)
      const draft = reviewDraft(steps)
      setAction({ id, kind: 'draft', draft })
    } catch (error) {
      setAction(null)
      const why = error instanceof ApiError && error.status === 503
        ? 'The configured agent provider is unavailable or not set up.'
        : 'Agent review could not produce a sign-in draft.'
      setFailure({ id, automaticFallback: true, message: `${why} No test was queued. Try automatic preparation or ask an authorized MCP agent to inspect the trace.` })
    } finally {
      setBusy(false)
    }
  }

  const queueTest = async () => {
    if (!action || (action.kind !== 'auto' && action.kind !== 'test') || !canConfirm) return
    const { id } = action
    setBusy(true)
    setFailure(undefined)
    try {
      const result = action.kind === 'auto'
        ? await api.prepareRecordedSignIn(project, id, account)
        : await api.testReviewedSignIn(project, id, action.draft.steps)
      if (typeof result.task_id !== 'number') throw new Error('Missing task ID')
      client.setQueryData<AccountRecordingsPage>(queryKey, (current) => current && ({
        ...current, items: current.items.map((row) => row.id === id
          ? { ...row, replay_task_id: result.task_id, validation: 'pending', validation_detail: null } : row),
      }))
      client.setQueryData<TestAccount[]>(['test-accounts', project], (accounts) =>
        accounts?.map((row) => row.id === result.account.id ? result.account : row))
      onQueued(id, result.task_id)
      void client.invalidateQueries({ queryKey: ['test-account-recordings', project, account.id] })
      void client.invalidateQueries({ queryKey: ['test-accounts', project] })
    } catch (err) {
      setFailure({ id, message: preparationFailure(err, action.kind === 'test') })
    } finally {
      setBusy(false)
      setAction(null)
    }
  }

  return <>
    <Dialog open onClose={busy ? undefined : onClose} maxWidth="md" fullWidth aria-labelledby="account-recordings-title">
      <DialogTitle id="account-recordings-title">Recordings · {account.label}</DialogTitle>
      <DialogContent dividers>
        <Typography color="text.secondary" variant="body2" sx={{ mb: 1.5 }}>
          Recordings are captured evidence. A reusable flow and a verified session are separate.
          Only limited trace metadata is shared for agent review. Reviewing a draft does not test it.
        </Typography>
        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap', mb: 2 }}>
          {account.kind && <Chip size="small" label={hasReusableSignIn(account) ? 'Reusable sign-in flow stored' : 'No reusable sign-in flow'} />}
          {account.secrets && <Chip size="small" label={`${account.secrets.length} reusable fields sealed`} />}
          {account.session !== undefined && <Chip size="small" label={account.session ? 'Verified session held' : 'No session held'} />}
        </Stack>
        {query.isPending && <CircularProgress size={24} aria-label="Loading recordings" />}
        {query.isError && <Alert severity="error" action={<Button onClick={() => void query.refetch()}>Retry</Button>}>
          Could not load recordings. {query.data ? 'Showing the last known status.' : ''}
        </Alert>}
        {!query.isPending && !query.isError && rows.length === 0 && <Typography color="text.secondary">
          {offset === 0 ? 'No saved recordings for this account.' : 'No more saved recordings.'}
        </Typography>}
        {requestedId !== undefined && !query.isPending && !rows.some((row) => row.id === requestedId) && (
          <Alert severity="info" sx={{ mb: 1 }}>Recording #{requestedId} is saved. Browse this account’s recordings to locate it.</Alert>
        )}
        <Stack spacing={1.25}>
          {rows.map((row) => {
            const validation = row.validation
            const taskId = row.replay_task_id
            const time = row.trace_at ?? row.closed_at ?? row.started_at
            return (
              <Paper key={row.id} variant="outlined" sx={{ p: 1.5, borderColor: requestedId === row.id ? 'primary.main' : undefined }}>
                <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'baseline', flexWrap: 'wrap' }}>
                  <Typography variant="subtitle1">Recording #{row.id} · {row.kind === 'signin' ? 'Sign in' : 'Sign up'}</Typography>
                  {time && <Typography variant="body2" color="text.secondary" component="time" dateTime={time}>{new Date(time).toLocaleString()}</Typography>}
                </Stack>
                <Typography variant="body2">{recordingCaptureSummary(row)}</Typography>
                <Typography variant="body2" role="status" sx={{ mt: 0.5 }}>
                  {row.kind === 'signup' ? 'Signup is never replayed.' : `Validation: ${validationLabels[validation] ?? 'Not tested'}`}
                  {taskId != null && ` · Ghost task #${taskId}`}
                </Typography>
                {row.validation_detail && <Typography variant="body2" color="text.secondary">{row.validation_detail}</Typography>}
                {failure?.id === row.id && <Alert severity="warning" sx={{ mt: 1 }} action={failure.automaticFallback && (
                  <Button size="small" disabled={!canActOn(row)} onClick={() => setAction({ id: row.id, kind: 'auto' })}>
                    Use automatic preparation
                  </Button>
                )}>{failure.message}</Alert>}
                {row.has_trace && <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 1, flexWrap: 'wrap' }}>
                  <Button size="small" variant="outlined" disabled={!writable} onClick={() => setView(row.id)}>View trace</Button>
                  {row.kind === 'signin' && <>
                    <Button size="small" variant="outlined" disabled={!canActOn(row)}
                      onClick={() => setAction({ id: row.id, kind: 'auto' })}>Prepare and test sign-in</Button>
                    <Button size="small" variant="outlined" disabled={!canActOn(row)}
                      onClick={() => setAction({ id: row.id, kind: 'review' })}>Review with agent</Button>
                  </>}
                </Stack>}
              </Paper>
            )
          })}
        </Stack>
        {!writable && <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>Project write access is required to view traces, request agent review, or test a sign-in.</Typography>}
      </DialogContent>
      <DialogActions>
        {(offset > 0 || nextOffset != null) && <Box sx={{ mr: 'auto' }}>
          <Button disabled={offset === 0 || query.isFetching || busy} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Newer recordings</Button>
          <Button disabled={nextOffset == null || query.isFetching || busy} onClick={() => { if (nextOffset != null) setOffset(nextOffset) }}>Older recordings</Button>
        </Box>}
        <Button disabled={busy} onClick={onClose}>Close recordings</Button>
      </DialogActions>
    </Dialog>
    {view !== null && writable && <RecordingTraceDialog key={`${project}:${view}`} project={project} id={view} onClose={() => setView(null)}
      onReview={canActOn(rows.find((row) => row.id === view)) ? () => {
        setView(null)
        setAction({ id: view, kind: 'review' })
      } : undefined} />}
    {action && writable && <Dialog open onClose={busy ? undefined : () => setAction(null)} aria-labelledby="prepare-signin-title">
      <DialogTitle id="prepare-signin-title">{signInActionTitles[action.kind]}</DialogTitle>
      <DialogContent>
        {action.kind === 'review' && <Typography>
          Review sends limited metadata from recording #{action.id} to the configured model. The model does not receive credentials or raw trace details. Reviewing only drafts a sign-in; it does not contact the application, queue a test, or update the account.
        </Typography>}
        {action.kind === 'draft' && <>
          <Typography>Proposed actions for recording #{action.id}. These event numbers refer to the saved trace. No test has been queued.</Typography>
          <Box component="ol" sx={{ mb: 0 }}>
            {action.draft.actions.map((description, index) => <Typography component="li" key={index}>{description}</Typography>)}
          </Box>
        </>}
        {(action.kind === 'auto' || action.kind === 'test') && <Typography>
          A Ghost will submit the credentials from recording #{action.id} to this application in a fresh browser to test sign-in. The test does not use a held session. The last working flow and session are preserved unless the test succeeds.
        </Typography>}
      </DialogContent>
      <DialogActions>
        <Button disabled={busy} onClick={() => setAction(action.kind === 'test' ? { ...action, kind: 'draft' } : null)}>
          {action.kind === 'draft' ? 'Discard draft' : 'Cancel'}
        </Button>
        {action.kind === 'review' && <Button variant="contained" disabled={!canConfirm} onClick={() => void review()}>
          {busy ? 'Reviewing…' : 'Send for review'}
        </Button>}
        {action.kind === 'draft' && <Button variant="contained" disabled={!canConfirm} onClick={() => setAction({ ...action, kind: 'test' })}>
          Test reviewed sign-in
        </Button>}
        {(action.kind === 'auto' || action.kind === 'test') && <Button variant="contained" disabled={!canConfirm} onClick={() => void queueTest()}>
          {busy ? 'Preparing…' : 'Queue fresh sign-in test'}
        </Button>}
      </DialogActions>
    </Dialog>}
  </>
}

function reviewDraft(steps: SignInTraceStep[]): ReviewDraft {
  if (!Array.isArray(steps) || !steps.length) throw new Error('Missing review steps')
  return {
    steps,
    // Render fixed action labels and numeric evidence references only, never model text or selectors.
    actions: steps.map((step) => {
      const kinds = referenceKinds.filter((kind) => Object.hasOwn(step, kind))
      const [kind] = kinds
      const index = step[kind]
      if (kinds.length !== 1 || typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0) {
        throw new Error('Invalid review step')
      }
      const ordinal = step.marker_index
      return `${traceActions[kind]} · Event ${index}${typeof ordinal === 'number' && Number.isSafeInteger(ordinal) && ordinal >= 0 ? ` · marker ${ordinal + 1}` : ''}`
    }),
  }
}

function preparationFailure(error: unknown, reviewed: boolean): string {
  if (error instanceof ApiError && error.status === 403) return 'You do not have permission to prepare this sign-in.'
  if (error instanceof ApiError && error.status === 409) return 'The sign-in could not be queued. Refresh the account and check for work already in progress.'
  if (error instanceof ApiError && error.status === 422) {
    if (reviewed) return 'Oddjob could not safely test this draft. No test was queued. Try automatic preparation or ask an authorized MCP agent to inspect the trace.'
    const reason = error.message.replace(/ Use explicit trace indices to derive the sign-in instead\.$/, '')
    return `${safeProposalRefusals.has(reason) ? reason : 'Oddjob could not safely prepare a sign-in from this trace.'} No test was queued. Inspect it with View trace or ask an authorized agent to derive a flow from the recorded events.`
  }
  return 'Could not confirm that the sign-in test was queued. Check this recording’s validation status before retrying.'
}
