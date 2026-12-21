import { useCallback, useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, IconButton, Stack, Switch, Tooltip, Typography,
  alpha,
} from '@mui/material'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, accountsAllowInvalidTls, type TestAccount } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useOptimistic } from '../lib/useOptimistic'
import { DataTable } from '../components/DataTable'
import type { ColumnDef } from '../lib/columns'
import { RecorderDialog } from '../components/RecorderDialog'
import { AccountRecordingsDialog, hasReusableSignIn } from '../components/AccountRecordingsDialog'
import { recordingCaptureSummary, savedRecordingId, TLS_ON_CHIP, tlsEditable, tlsState, type SavedRecording } from '../lib/recorder'
import { neon, glow } from '../theme'

// Old servers do not expose ordinary replay activity. Watch only renewals
// initiated here, and only until the account reports a check or the window ends.
type LegacyRenewal = { project: string; accountId: number; checkedAt: string | null; until: number }

function replayInProgress(row: TestAccount, legacy?: LegacyRenewal) {
  return row.replay_active ?? (legacy?.accountId === row.id && legacy.checkedAt === row.checked_at && Date.now() < legacy.until)
}

/** The provisioned accounts: the ones a browser signup made, and the ones a
 *  recorded sign-in renews.
 *
 *  A SECOND view rather than more rows in the captured-credentials table,
 *  and deliberately. Those rows are secrets somebody found; these are
 *  accounts the engagement made or was given, and the question each asks
 *  is different — "whose password is this" against "will this still sign
 *  me in next week". Sitting an account with a lifecycle inside a list of
 *  findings would make both lists mean less.
 *
 *  The state column is the honest one: `authenticated` only after a replay
 *  reached a checked signed-in page. `unknown` is not a session and the
 *  Renew button is the only thing offered for it.
 *
 *  Certificate handling is a column of its own, because it is a property
 *  of ONE account on ONE origin — not of the engagement, the session or
 *  the browser. An account that verifies normally says so without a
 *  warning; the chip only appears on the accounts where a certificate
 *  Chromium would refuse is being accepted, and turning it back off is
 *  the switch on the same row.
 */
export function TestAccountsView({ project, origin }: {
  project: string | null
  /** Where the operator was looking, when they came from a target's
   *  application: pre-fills the recorder's origin. */
  origin?: string
}) {
  const { canWrite, isAdmin } = useAuth()
  const qc = useQueryClient()
  const writable = !!project && canWrite(project)

  const [recording, setRecording] = useState(false)
  const [account, setAccount] = useState<TestAccount | undefined>()
  const [receipt, setReceipt] = useState<{ project: string; saved: SavedRecording }>()
  const [recordings, setRecordings] = useState<{
    project: string; account: Pick<TestAccount, 'id' | 'label'>; requestedId?: number
  }>()

  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ project: string; text: string } | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  const opt = useOptimistic()
  const tlsKey = (id: number) => `accounts:${project}:${id}:allow_invalid_tls`
  const [legacyRenewal, setLegacyRenewal] = useState<LegacyRenewal>()
  const legacy = legacyRenewal?.project === project ? legacyRenewal : undefined

  const { data, isLoading, error: loadError } = useQuery({
    queryKey: ['test-accounts', project],
    queryFn: () => api.testAccounts(project as string),
    enabled: !!project,
    refetchInterval: ({ state }) => state.data?.some((row) =>
      row.validation === 'pending' || row.candidate_validation === 'pending' || replayInProgress(row, legacy)) ? 2500 : false,
    // Credentials-adjacent: do not sit in the cache behind the operator.
    gcTime: 0, staleTime: 0,
  })

  const refresh = useCallback(() => {
    qc.invalidateQueries({ queryKey: ['test-accounts', project] })
  }, [qc, project])

  const renew = async (a: TestAccount) => {
    if (!project) return
    setError(null); setNotice(null); setBusy(a.id)
    try {
      const r = await api.renewTestSession(project, a.id)
      if (r.account.replay_active === undefined) {
        setLegacyRenewal({ project, accountId: a.id, checkedAt: a.checked_at, until: Date.now() + 120_000 })
      }
      qc.setQueryData<TestAccount[]>(['test-accounts', project], (rows) =>
        rows?.map((row) => row.id === a.id ? r.account : row))
      setError(null)
      // Say what was queued and where it will land, rather than pretending
      // a session exists: it does not until the replay reports one.
      setBusy(null)
      refresh()
      // The queue's own row is the progress; point at it.
      setNotice({ project, text: `Renewal task ${r.task_id} queued for “${a.label}”. ` +
        'The table refreshes when the Ghost reports the result.' })
    } catch (e) {
      setBusy(null)
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  /** Turn certificate checking back on (or off) for one account.
   *
   *  A write against the account's own row, project-user and never
   *  admin-gated, because an operator who recorded against a staging box
   *  is the one who knows it is still a staging box. 409 means a recording
   *  or a replay is using the account right now; the server's sentence is
   *  shown as it came, since it names which.
   */
  const setTls = async (a: TestAccount, allow: boolean) => {
    if (!project) return
    setError(null); setNotice(null)
    // Optimistic (`lib/optimistic.ts`): the switch moves on the click
    // and is not disabled while the PATCH is out. A refusal — the 409
    // above included — puts it back and the app-wide alert carries the
    // server's sentence as it came.
    await opt.run({
      key: tlsKey(a.id), next: allow,
      label: `${allow ? 'allow any certificate for' : 'restore certificate checks for'} “${a.label}”`,
      send: () => api.setAccountTls(project, a.id, allow),
      reconcile: (updated) => accountsAllowInvalidTls(updated),
      onSuccess: (updated) => {
        // The row updates from the response rather than waiting for a
        // refetch: a switch that springs back while the list reloads
        // reads as a refusal.
        qc.setQueryData<TestAccount[]>(['test-accounts', project], (rows) =>
          rows?.map((r) => (r.id === updated.id ? updated : r)))
        setNotice({
          project,
          text: allow
            ? `“${a.label}” now accepts any certificate from ${a.origin}. `
              + 'Turn it off again as soon as the application is fixed.'
            : `“${a.label}” now uses normal certificate verification for ${a.origin}.`,
        })
      },
    })
  }

  const retire = async (a: TestAccount) => {
    if (!project) return
    setError(null); setBusy(a.id)
    try {
      await api.retireTestAccount(project, a.id)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
    setBusy(null)
    refresh()
  }

  const columns: ColumnDef<TestAccount>[] = useMemo(() => [
    {
      field: 'label', headerName: 'Account', flex: 1.6, minWidth: 220,
      renderCell: (p) => (
        <Box>
          <Box sx={{ color: neon.cyan }}>{p.row.label}</Box>
          <Box sx={{
            color: alpha(neon.muted, 0.8), fontSize: 10.5,
            fontFamily: `'Share Tech Mono', monospace`,
          }}>{p.row.origin}</Box>
        </Box>
      ),
    },
    {
      field: 'recordings', headerName: 'Capture', width: 153, sortable: false,
      renderCell: ({ row }) => (
        <Box>
          <Button size="small" onClick={() => { if (project) setRecordings({ project, account: row }) }}>
            Recordings
          </Button>
          {row.has_trace === true && <Typography variant="caption" sx={{ display: 'block' }}>Trace stored</Typography>}
        </Box>
      ),
    },
    {
      field: 'kind', headerName: 'Kind', width: 108,
      type: 'singleSelect', valueOptions: ['signup', 'signin'],
      renderCell: (p) => (
        <Tooltip title={p.row.kind === 'signup' ? 'Signup is never replayed.' : 'Account associated with a sign-in.'}>
          <Chip size="small" label={p.row.kind === 'signup' ? 'signup · once' : 'sign-in'}
            sx={{
              height: 19, fontSize: 10,
              bgcolor: alpha(p.row.kind === 'signup' ? neon.purple : neon.cyan, 0.13),
              color: p.row.kind === 'signup' ? neon.purple : neon.cyan,
              border: `1px solid ${alpha(p.row.kind === 'signup' ? neon.purple : neon.cyan, 0.5)}`,
            }} />
        </Tooltip>
      ),
    },
    {
      field: 'recorded', headerName: 'Sign-in flow', width: 156, sortable: false,
      renderCell: ({ row }) => {
        const ready = hasReusableSignIn(row)
        const name = ready ? 'Flow stored' : row.readiness === 'trace_only' ? 'Trace only'
          : row.readiness === 'signup_only' ? 'Signup only' : 'No reusable flow'
        return <Box>
          <Box>{name}</Box>
          {row.candidate_validation && row.candidate_validation !== 'none' && row.candidate_task_id !== row.validation_task_id
            ? <Typography variant="caption">Latest test: {row.candidate_validation === 'unknown' ? 'inconclusive' : row.candidate_validation}</Typography>
            : row.validation && row.validation !== 'none' && <Typography variant="caption">Validation: {row.validation}</Typography>}
        </Box>
      },
    },
    {
      field: 'state', headerName: 'Last verification', width: 150,
      renderCell: (p) => {
        const s = p.row.state
        const c = s === 'authenticated' ? neon.green
          : s === 'not_authenticated' ? neon.red
            : s === 'unrecorded' ? neon.muted : neon.yellow
        const label = s === 'unrecorded' ? 'not replayed yet'
          : s === 'not_authenticated' ? 'not signed in'
            : s
        return (
          <Tooltip title={p.row.state_detail ?? ''}>
            <Box sx={{ color: c, textShadow: s === 'authenticated' ? glow(c, 0.4) : undefined }}>
              {label}
            </Box>
          </Tooltip>
        )
      },
    },
    {
      field: 'session', headerName: 'Session', width: 170,
      sortable: false,
      renderCell: (p) => {
        const s = p.row.session
        if (!s) {
          return <Box sx={{ color: alpha(neon.muted, 0.6) }}>none held</Box>
        }
        const until = s.expires_at
          ? new Date(s.expires_at).toLocaleString()
          : 'expiry unknown'
        return <Box sx={{ color: neon.green, fontSize: 11.5 }}>{s.expires_at ? `expires ${until}` : until}</Box>
      },
    },
    {
      field: 'secrets', headerName: 'Reusable fields', width: 150,
      sortable: false,
      renderCell: (p) => (
        <Box sx={{ color: alpha(neon.muted, 0.9), fontSize: 11 }}>
          {p.row.secrets.length === 0 ? 'None extracted'
            : <Tooltip title={p.row.secrets.join(', ')}>
                <span>{p.row.secrets.length} sealed</span>
              </Tooltip>}
        </Box>
      ),
    },
    {
      field: 'allow_invalid_tls', headerName: 'Certificate', width: 196,
      sortable: false,
      renderCell: (p) => {
        const on = opt.value(tlsKey(p.row.id), accountsAllowInvalidTls(p.row))
        const t = tlsState(on)
        const gate = tlsEditable(
          { retired_at: p.row.retired_at, busy: busy === p.row.id }, writable)
        return (
          <Tooltip title={gate.why ?? t.hint}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, minWidth: 0 }}>
              <Switch size="small" checked={on} disabled={!gate.ok}
                onChange={(_, v) => { void setTls(p.row, v) }}
                sx={{ py: 0, ml: -0.5 }} />
              <Box sx={{
                fontSize: 11, minWidth: 0, whiteSpace: 'nowrap',
                overflow: 'hidden', textOverflow: 'ellipsis',
                color: on ? neon.orange : alpha(neon.muted, 0.9),
              }}>
                {on ? TLS_ON_CHIP : 'normal verification'}
              </Box>
            </Box>
          </Tooltip>
        )
      },
    },
    {
      field: 'id', headerName: '', width: 340, sortable: false,
      renderCell: (p) => (
        <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
          <Tooltip title={hasReusableSignIn(p.row)
            ? 'Replay the recorded sign-in and check the page before handing over a session'
            : 'Open Recordings to prepare and test a reusable sign-in.'}>
            <span>
              <Button size="small" disabled={!writable || !hasReusableSignIn(p.row) || p.row.can_renew === false || p.row.validation === 'pending' || replayInProgress(p.row, legacy) || !!p.row.retired_at || busy === p.row.id}
                onClick={() => renew(p.row)}>
                Renew
              </Button>
            </span>
          </Tooltip>
          <Button size="small" disabled={!writable || !!p.row.retired_at} onClick={() => { setAccount(p.row); setRecording(true) }}>Record sign-in</Button>
          {p.row.retired_at ? (
            <Chip size="small" label="retired" sx={{
              height: 18, fontSize: 10, color: neon.muted,
              border: `1px solid ${alpha(neon.muted, 0.4)}`,
            }} />
          ) : (
            <Tooltip title="Stop future recording and replay, and expire held sessions. Sealed values remain until the account is deleted.">
              <span>
                <IconButton size="small" disabled={!writable || busy === p.row.id}
                  onClick={() => retire(p.row)} sx={{ color: neon.muted, '&:hover': { color: neon.red } }}>
                  <Typography sx={{ fontSize: 11 }}>retire</Typography>
                </IconButton>
              </span>
            </Tooltip>
          )}
          {isAdmin(project) && (
            <Tooltip title="Delete the account, sealed credentials, sessions and recording traces">
              <IconButton size="small" onClick={async () => {
                if (!project || !window.confirm('Delete this account, its sealed credentials, sessions and recording traces? Recording metadata may remain.')) return
                try { await api.deleteTestAccount(project, p.row.id); refresh() } catch (e) {
                  setError(e instanceof ApiError ? e.message : String(e))
                }
              }} sx={{ color: neon.muted, '&:hover': { color: neon.red } }}>
                <Typography sx={{ fontSize: 11 }}>delete</Typography>
              </IconButton>
            </Tooltip>
          )}
        </Stack>
      ),
    },
    // The handlers close over `project`, `busy` and `refresh`, which are
    // listed; they are re-created every render, which a list cannot express.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  ], [busy, project, writable, isAdmin, legacy, opt.version])

  const rows = data ?? []
  const openSavedRecordings = (saved: SavedRecording) => {
    const id = savedRecordingId(saved)
    if (project && id !== null) setRecordings({ project, account: { id, label: saved.label ?? `Account #${id}` }, requestedId: saved.recording_id })
  }
  const viewingAccount = recordings?.project === project && recordings
    ? rows.find((row) => row.id === recordings.account.id) ?? recordings.account
    : null
  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', flex: 1, height: '100%', minHeight: 0, gap: 1 }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <Typography sx={{ color: neon.muted, fontSize: 12 }}>
          Recordings capture evidence. A prepared sign-in flow can be tested and used to renew a session.
        </Typography>
        <Box sx={{ flex: 1 }} />
        <Button
          variant="contained" size="small" disabled={!writable}
          onClick={() => { setAccount(undefined); setRecording(true) }}
        >
          Record an account
        </Button>
      </Stack>
      {!project && (
        <Alert severity="info">
          Pick an engagement first: a test account belongs to one.
        </Alert>
      )}
      {error && <Alert severity="error" onClose={() => setError(null)}>{error}</Alert>}
      {receipt?.project === project && receipt && (
        <Alert severity="success" role="status" onClose={() => setReceipt(undefined)} action={
          savedRecordingId(receipt.saved) !== null && <Button color="inherit" size="small" onClick={() => openSavedRecordings(receipt.saved)}>Open recordings</Button>
        }>
          Recording #{receipt.saved.recording_id} saved · {receipt.saved.recording_kind === 'signup' ? 'Sign up' : 'Sign in'}
          {receipt.saved.label && ` · ${receipt.saved.label}`} · {recordingCaptureSummary(receipt.saved)}
        </Alert>
      )}
      {notice?.project === project && notice && (
        <Alert severity="info" onClose={() => setNotice(null)}>{notice.text}</Alert>
      )}
      {loadError && (
        <Alert severity="error">
          {loadError instanceof ApiError ? loadError.message : String(loadError)}
        </Alert>
      )}
      <DataTable
        rows={rows}
        columns={columns as ColumnDef[]}
        loading={isLoading}
        error={null}
        initialSort={{ field: 'label', sort: 'asc' }}
        project={project}
        canWrite={writable}
        note={writable ? undefined : 'read-only'}
      />
      {project && (
        <RecorderDialog
          project={project}
          open={recording}
          initialOrigin={origin}
          account={account}
          existing={rows}
          onClose={() => setRecording(false)}
          onSaved={(saved, open) => {
            setReceipt({ project, saved })
            if (open) openSavedRecordings(saved)
            refresh()
          }}
        />
      )}
      {project && recordings?.project === project && viewingAccount && (
        <AccountRecordingsDialog key={`${project}:${viewingAccount.id}`} project={project} account={viewingAccount}
          requestedId={recordings.requestedId} writable={writable} onClose={() => setRecordings(undefined)}
          onQueued={(recordingId, taskId) => setNotice({ project, text: `Fresh sign-in test #${taskId} queued for recording #${recordingId}. Open Recordings for its validation result.` })} />
      )}
    </Box>
  )
}
