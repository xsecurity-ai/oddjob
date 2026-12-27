import { Suspense, createContext, lazy, useContext, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Alert, Box, Button, Checkbox, Chip, CircularProgress, Dialog, DialogContent,
  DialogTitle, Divider, IconButton, List, ListItemButton, ListItemText, MenuItem,
  Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip,
  Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import MergeTypeIcon from '@mui/icons-material/MergeType'
import ShareIcon from '@mui/icons-material/ShareOutlined'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import KeyIcon from '@mui/icons-material/Key'
import SmartToyIcon from '@mui/icons-material/SmartToyOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, SEVERITY_RANK, type HttpxFingerprint, type Target, type TargetReachability, type TlsInfo } from '../lib/api'
import { altHostnames, asnLabel, expiryNote, listText, resolvedAddresses } from '../lib/evidence'
import { Timeline } from './Timeline'
import { LogBook } from './LogBook'
import { MergeTargetsDialog } from './MergeTargetsDialog'
import { ViewBoundary } from './ViewBoundary'
import { ShareTargetDialog } from './ShareTargetDialog'
import { WafEvidence } from './WafEvidence'
import { useStoredFlag } from '../lib/useStoredFlag'
import { useAuth } from '../lib/auth'
import { parse, push, replace, useRouteParam } from '../lib/route'
import { openTargetIntel } from '../lib/intel'
import { RepositoryLinks } from './RepositoryLinks'
import { TargetTaskButton, useOpenTasks } from './TargetTaskButton'
import { REACHABILITY, REACHABILITY_OPTIONS } from '../lib/waf'
import { neon, glow, themed } from '../theme'

const TargetAgentPane = lazy(() => import('./TargetAgentPane').then((m) => ({ default: m.TargetAgentPane })))
const VulnModal = lazy(() => import('./VulnModal').then((m) => ({ default: m.VulnModal })))
const TargetIntel = lazy(() => import('./TargetIntel').then((m) => ({ default: m.TargetIntel })))

/* --------------------------------------------------------------------------
   A single modal instance lives at the app root; any grid cell opens it via
   useHostModal(). That avoids threading open/close state and a <Dialog>
   through four separate views, and means only one detail query is ever in
   flight.
   -------------------------------------------------------------------------- */

type Ctx = {
  /** Open it. NAVIGATES -- the URL is what actually opens the window,
   *  so a host clicked in a grid and a host in a pasted link take the
   *  same path and the address bar is never behind. */
  open: (project: string, host: string, opts?: { agent?: boolean; waf?: boolean }) => void
  /** Render it. Called by App when the route says so, and by nothing
   *  else: if this set state directly from a click there would be two
   *  ways in and the bar would be one of them only sometimes. */
  show: (project: string, host: string) => void
  /** Stop rendering it, without touching the URL. The route already
   *  says it is shut by the time this is called. */
  hide: () => void
  /** Shut it FROM the window -- the X, or clicking the backdrop. Goes
   *  through the URL so Back behaves and the link stops naming a host
   *  that is no longer on screen. */
  close: () => void
}
const HostModalCtx = createContext<Ctx | null>(null)

export function useHostModal(): Ctx {
  const c = useContext(HostModalCtx)
  if (!c) throw new Error('useHostModal outside HostModalProvider')
  return c
}

const SEV_COLOR: Record<string, string> = themed(() => ({
  critical: neon.red, high: neon.orange, medium: neon.yellow,
  low: neon.cyan, info: neon.muted,
}))

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Box sx={{ minWidth: 150 }}>
      <Typography sx={{
        fontFamily: `'Orbitron', sans-serif`, fontSize: 9.5, letterSpacing: '0.16em',
        textTransform: 'uppercase', color: alpha(neon.cyan, 0.75), mb: 0.4,
      }}>{label}</Typography>
      <Box sx={{ fontSize: 13, color: neon.text, wordBreak: 'break-word' }}>{children}</Box>
    </Box>
  )
}

/** A monospace value with a copy button: a JARM or favicon hash is
 *  something you paste into a search, not read. */
function CopyRow({ label, value }: { label: string; value: string }) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
      <Typography sx={{ fontSize: 11, color: neon.muted, minWidth: 96 }}>{label}</Typography>
      <Typography sx={{
        fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5,
        color: neon.text, wordBreak: 'break-all',
      }}>{value}</Typography>
      <Tooltip title="Copy">
        <IconButton size="small" aria-label={`Copy ${label}`}
          onClick={() => void navigator.clipboard?.writeText(value)}
          sx={{ color: neon.muted, '&:hover': { color: neon.cyan } }}>
          <ContentCopyIcon sx={{ fontSize: 14 }} />
        </IconButton>
      </Tooltip>
    </Stack>
  )
}

function FlagChip({ label, color }: { label: string; color: string }) {
  return (
    <Chip size="small" label={label} sx={{
      height: 19, fontSize: 10, bgcolor: alpha(color, 0.18), color,
      border: `1px solid ${alpha(color, 0.6)}`,
    }} />
  )
}

/** The certificate httpx saw. Absent entirely when there is no `tls`. */
function TlsSection({ tls }: { tls: TlsInfo }) {
  const issuer = [listText(tls.issuer_cn), listText(tls.issuer_org)].filter(Boolean).join(' / ')
  const proto = [tls.tls_version, tls.cipher].filter(Boolean).join(' · ')
  const note = expiryNote(tls)
  const flags: [string, boolean | undefined, string][] = [
    ['expired', tls.expired, neon.red], ['hostname mismatch', tls.mismatched, neon.red],
    ['revoked', tls.revoked, neon.red], ['untrusted', tls.untrusted, neon.red],
    ['self-signed', tls.self_signed, neon.yellow],
    ['wildcard', tls.wildcard_certificate, neon.yellow],
  ]
  const on = flags.filter(([, v]) => v === true)
  const rows = [listText(tls.subject_cn), issuer, proto, tls.not_before || tls.not_after]
    .filter(Boolean).length
  return (
    <Section title="TLS / certificate" count={rows}>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2.5 }}>
        {listText(tls.subject_cn) && <Field label="Subject">{listText(tls.subject_cn)}</Field>}
        {issuer && <Field label="Issuer">{issuer}</Field>}
        {proto && <Field label="Protocol">{proto}</Field>}
        {(tls.not_before || tls.not_after) && (
          <Field label="Validity">
            {tls.not_before ?? '?'} → {tls.not_after ?? '?'}
            {note && (
              <Typography component="span" sx={{
                ml: 1, fontSize: 11, fontWeight: 700,
                color: /EXPIRED/.test(note) ? neon.red : neon.muted,
              }}>{note}</Typography>
            )}
          </Field>
        )}
      </Box>
      {on.length > 0 && (
        <Stack direction="row" spacing={0.8} useFlexGap sx={{ flexWrap: 'wrap', mt: 1 }}>
          {on.map(([l, , c]) => <FlagChip key={l} label={l} color={c} />)}
        </Stack>
      )}
    </Section>
  )
}

/** Fingerprints that pivot (JARM, favicon hash) and who hosts it. */
function FingerprintSection({ h }: { h: HttpxFingerprint }) {
  const addrs = resolvedAddresses(h)
  const asn = asnLabel(h.asn)
  const cname = listText(h.cname)
  const cdn = h.cdn_name || (h.cdn === true ? (h.cdn_type || 'yes') : '')
  const n = [h.jarm, h.favicon_mmh3, cname, cdn, asn].filter(Boolean).length
    + (addrs.length ? 1 : 0)
  return (
    <Section title="Fingerprints & infrastructure" count={n}>
      <Stack spacing={0.6}>
        {h.jarm && <CopyRow label="JARM" value={h.jarm} />}
        {h.favicon_mmh3 && <CopyRow label="Favicon mmh3" value={String(h.favicon_mmh3)} />}
        {cname && <Stack direction="row" spacing={1}>
          <Typography sx={{ fontSize: 11, color: neon.muted, minWidth: 96 }}>CNAME</Typography>
          <Typography sx={{ fontSize: 12.5, color: neon.text, wordBreak: 'break-all' }}>{cname}</Typography>
        </Stack>}
        {asn && <Stack direction="row" spacing={1}>
          <Typography sx={{ fontSize: 11, color: neon.muted, minWidth: 96 }}>ASN</Typography>
          <Typography sx={{ fontSize: 12.5, color: neon.text }}>{asn}</Typography>
        </Stack>}
        {addrs.length > 0 && <Stack direction="row" spacing={1}>
          <Typography sx={{ fontSize: 11, color: neon.muted, minWidth: 96 }}>Resolves to</Typography>
          <Box component="ul" sx={{ m: 0, pl: 2, fontSize: 12.5, color: neon.text }}>
            {addrs.map((a) => <li key={a}>{a}</li>)}
          </Box>
        </Stack>}
        {cdn && <Box><FlagChip label={`behind CDN: ${cdn}`} color={neon.cyan} /></Box>}
      </Stack>
    </Section>
  )
}

const Dash = () => <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
const dash = <Dash />

/** Every DNS record seen at the host's name, grouped by type. */
function DnsSection({ project, host }: { project: string; host: string }) {
  const { data } = useQuery({
    queryKey: ['dns-records', project, host],
    queryFn: () => api.dnsRecords(project, host),
  })
  const rows = data ?? []
  return (
    <Section title="DNS Records" count={rows.length}>
      <Table size="small">
        <TableHead><TableRow>
          {['Type', 'Name', 'Value', 'TTL', 'Last seen'].map((h) =>
            <TableCell key={h} sx={headSx}>{h}</TableCell>)}
        </TableRow></TableHead>
        <TableBody>
          {rows.map((r) => (
            <TableRow key={`${r.rtype}|${r.name}|${r.value}`} hover>
              <TableCell sx={{ ...cellSx, color: neon.cyan, fontWeight: 700 }}>{r.rtype}</TableCell>
              <TableCell sx={{ ...cellSx, color: r.name === host ? neon.muted : neon.text }}>
                {r.name}
              </TableCell>
              <TableCell sx={{ ...cellSx, wordBreak: 'break-all', maxWidth: 520 }}>{r.value}</TableCell>
              <TableCell sx={{ ...cellSx, color: neon.muted }}>{r.ttl ?? ''}</TableCell>
              <TableCell sx={{ ...cellSx, color: neon.muted }}>
                {r.last_seen.slice(0, 16).replace('T', ' ')}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Section>
  )
}

function Section({ title, count, children }: { title: string; count?: number; children: ReactNode }) {
  return (
    <Box sx={{ mt: 3 }}>
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "baseline",
          mb: 1
        }}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.16em',
          textTransform: 'uppercase', color: neon.pink, textShadow: glow(neon.pink, 0.5),
        }}>{title}</Typography>
        {count !== undefined && <Typography sx={{ color: neon.muted, fontSize: 11 }}>{count}</Typography>}
      </Stack>
      {count === 0
        ? <Typography sx={{ color: alpha(neon.muted, 0.6), fontSize: 12.5 }}>None recorded.</Typography>
        : children}
    </Box>
  );
}

const headSx = themed(() => ({
  fontFamily: `'Orbitron', sans-serif`, fontSize: 9.5, letterSpacing: '0.12em',
  textTransform: 'uppercase', color: alpha(neon.cyan, 0.8),
  borderBottom: `1px solid ${alpha(neon.cyan, 0.3)}`, py: 0.6,
} as const))
const cellSx = themed(() => ({
  fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5, color: neon.text,
  borderBottom: `1px solid ${alpha(neon.purple, 0.12)}`, py: 0.6,
} as const))

/** Combine this target with another, from the window that is showing it.
 *
 *  Merging was reachable only from the row menu in the targets grid.
 *  An operator who has opened a host -- read its services, seen the
 *  findings, and only then recognised it as a row they already have
 *  under another name -- had to close the window, find the row again
 *  and use the menu. That is the moment the decision is actually made,
 *  so the action belongs here too.
 *
 *  Reads the same `target-detail` query `Body` does, so the header
 *  shares that cache rather than fetching the host a second time.
 *  Rendered as nothing at all until it arrives: a merge button that
 *  appears before the thing it would merge is a button that can be
 *  pressed with no source.
 */
function MergeButton({ project, host, onMerged }: {
  project: string; host: string
  onMerged: (survivingHost: string) => void
}) {
  const { canWrite } = useAuth()
  const [open, setOpen] = useState(false)
  const { data } = useQuery({
    queryKey: ['target-detail', project, host],
    queryFn: () => api.targetDetail(project, host),
  })
  // `canWrite` takes the project code -- it is a function, not a
  // flag, because the role is per project and this window is opened
  // from views that span several.
  const mayWrite = canWrite(project)
  const t = data?.target
  if (!t) return null
  return (
    <>
      <Tooltip title={mayWrite
        ? 'Combine this target with another — services, findings and '
          + 'web exchanges move, and you choose which name survives'
        : 'Read-only on this project'}>
        <span>
          <Button size="small" disabled={!mayWrite}
            startIcon={<MergeTypeIcon fontSize="small" />}
            onClick={() => setOpen(true)}
            sx={{ fontSize: 11.5, color: neon.yellow,
                  borderColor: alpha(neon.yellow, 0.45) }}
            variant="outlined">
            Merge
          </Button>
        </span>
      </Tooltip>
      {open && (
        // No `candidates`: this window has no target list of its own,
        // so the dialog fetches one on the same key the grid uses.
        <MergeTargetsDialog project={project} source={t}
          onMerged={onMerged} onClose={() => setOpen(false)} />
      )}
    </>
  )
}

/** Share this target with another engagement, from its own window.
 *
 *  Same cache as `MergeButton`, and the same rule about appearing only
 *  once there is a target to act on. Admin only: the server requires
 *  admin on both projects, and a button a contributor would be refused
 *  by is a button that teaches people the feature is broken. */
function ShareButton({ project, host }: { project: string; host: string }) {
  const { roleOn } = useAuth()
  const [open, setOpen] = useState(false)
  const { data } = useQuery({
    queryKey: ['target-detail', project, host],
    queryFn: () => api.targetDetail(project, host),
  })
  const t = data?.target
  if (!t || roleOn(project) !== 'admin') return null
  const n = t.shared_projects?.length ?? 0
  return (
    <>
      <Tooltip title={n > 1
        ? `Shared with ${t.shared_projects!.filter((c) => c !== project).join(', ')}`
        : 'Make this one target a member of another engagement too'}>
        <Button size="small" variant="outlined"
          startIcon={<ShareIcon fontSize="small" />}
          onClick={() => setOpen(true)}
          sx={{ fontSize: 11.5, mr: 1, color: neon.yellow,
                borderColor: alpha(neon.yellow, 0.45) }}>
          {n > 1 ? `Shared ×${n}` : 'Share'}
        </Button>
      </Tooltip>
      {open && <ShareTargetDialog project={project} target={t}
                                  onClose={() => setOpen(false)} />}
    </>
  )
}

function CredentialsSection({ project, host, creds }: {
  project: string; host: string; creds: import('../lib/api').Credential[]
}) {
  const { canWrite } = useAuth()
  const qc = useQueryClient()
  const [pickOpen, setPickOpen] = useState(false)
  const [selected, setSelected] = useState<Set<number>>(new Set())

  const allCreds = useQuery({
    queryKey: ['credentials', project],
    queryFn: () => api.credentials(project),
    enabled: pickOpen,
  })

  const assignMut = useMutation({
    mutationFn: (ids: number[]) => api.assignTargetCredentials(project, host, ids),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['target-detail', project, host] })
      setPickOpen(false)
      setSelected(new Set())
    },
  })

  const toggle = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id); else next.add(id)
      return next
    })
  }

  // The set of credential ids that currently apply to this target.
  const appliedIds = new Set(creds.map((c) => c.id))
  // All project credentials, for the picker.
  const pool = (allCreds.data?.items ?? []) as import('../lib/api').Credential[]

  return (
    <Box sx={{ mt: 3 }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'baseline', mb: 1 }}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.16em',
          textTransform: 'uppercase', color: neon.pink, textShadow: glow(neon.pink, 0.5),
        }}>Credentials</Typography>
        <Typography sx={{ color: neon.muted, fontSize: 11 }}>{creds.length}</Typography>
        {canWrite(project) && (
          <Button size="small" startIcon={<KeyIcon fontSize="small" />}
            onClick={() => { setSelected(new Set()); setPickOpen(true) }}
            sx={{ ml: 'auto', fontSize: 11.5, color: neon.cyan,
                  borderColor: alpha(neon.cyan, 0.45) }}
            variant="outlined">
            Assign
          </Button>
        )}
      </Stack>
      {creds.length === 0
        ? <Typography sx={{ color: alpha(neon.muted, 0.6), fontSize: 12.5 }}>
            None on file for this target.</Typography>
        : (
          <Table size="small">
            <TableHead><TableRow>
              {['Host', 'Kind', 'Username', 'Secret'].map((h) =>
                <TableCell key={h} sx={headSx}>{h}</TableCell>)}
            </TableRow></TableHead>
            <TableBody>
              {creds.map((c) => (
                <TableRow key={c.id} hover>
                  <TableCell sx={cellSx}>{c.host || dash}</TableCell>
                  <TableCell sx={cellSx}>
                    <Chip label={c.kind} size="small"
                      sx={{ fontSize: 10.5, height: 20 }} />
                  </TableCell>
                  <TableCell sx={cellSx}>{c.username || dash}</TableCell>
                  <TableCell sx={cellSx}>
                    {c.secret_set
                      ? <Box component="span" sx={{ color: neon.muted }}>••••••</Box>
                      : dash}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

      {pickOpen && (
        <Dialog open onClose={() => setPickOpen(false)} maxWidth="sm" fullWidth>
          <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 13,
                              letterSpacing: '0.1em', color: neon.pink }}>
            Assign credentials to {host}
          </DialogTitle>
          <Divider />
          <DialogContent dividers>
            {pool.length === 0
              ? <Typography sx={{ color: neon.muted, py: 2 }}>
                  No credentials in this project yet.</Typography>
              : (
                <>
                  <List dense disablePadding sx={{ maxHeight: 340, overflowY: 'auto' }}>
                    {pool.map((c) => (
                      <ListItemButton key={c.id} onClick={() => toggle(c.id)}
                        selected={selected.has(c.id)}>
                        <Checkbox size="small" checked={appliedIds.has(c.id) || selected.has(c.id)}
                          sx={{ color: neon.cyan, mr: 0.5 }} />
                        <ListItemText
                          primary={`${c.host || '(no host)'} — ${c.kind}${c.username ? ' / ' + c.username : ''}`}
                          secondary={appliedIds.has(c.id) && !selected.has(c.id)
                            ? 'Currently applied to this target' : undefined}
                          sx={{ '& .MuiListItemText-primary': { fontSize: 12.5 },
                                '& .MuiListItemText-secondary': { fontSize: 11, color: neon.muted } }} />
                      </ListItemButton>
                    ))}
                  </List>
                  <Stack direction="row" spacing={1} sx={{ mt: 1.5 }}>
                    <Button size="small" variant="outlined"
                      onClick={() => setSelected(new Set(pool.map((c) => c.id)))}
                      sx={{ fontSize: 11.5, color: neon.cyan, borderColor: alpha(neon.cyan, 0.4) }}>
                      Select all
                    </Button>
                    <Button size="small" variant="outlined"
                      onClick={() => setSelected(new Set())}
                      sx={{ fontSize: 11.5, color: neon.muted, borderColor: alpha(neon.muted, 0.3) }}>
                      Clear
                    </Button>
                  </Stack>
                </>
              )}
          </DialogContent>
          <Box sx={{ px: 2, py: 1.5 }}>
            <Button size="small" variant="contained" disabled={assignMut.isPending}
              onClick={() => assignMut.mutate(Array.from(selected))}
              sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.08em' }}>
              {assignMut.isPending ? 'Saving…' : `Assign ${selected.size} credential${selected.size === 1 ? '' : 's'}`}
            </Button>
          </Box>
        </Dialog>
      )}
    </Box>
  )
}

type WafObservation = Pick<Target, 'observed_waf' | 'reachability' | 'waf_notes'>

function WafObservationSection({ project, target, canWrite }: {
  project: string; target: Target; canWrite: boolean
}) {
  const qc = useQueryClient()
  const [edit, setEdit] = useState<{ original: WafObservation; draft: WafObservation } | null>(null)
  const save = useMutation({
    mutationFn: (patch: Partial<WafObservation>) => api.patchTarget(project, target.host, patch),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['target-detail'] }),
        qc.invalidateQueries({ queryKey: ['targets'] }),
        qc.invalidateQueries({ queryKey: ['target-waf-summary'] }),
      ])
      setEdit(null)
    },
  })
  const draft = edit?.draft
  const status = REACHABILITY[target.reachability]
  const patch: Partial<WafObservation> = {}
  if (edit) {
    const { original, draft } = edit
    const product = draft.observed_waf?.trim() || null
    const notes = draft.waf_notes?.trim() || null
    if (product !== original.observed_waf) patch.observed_waf = product
    if (draft.reachability !== original.reachability) patch.reachability = draft.reachability
    if (notes !== original.waf_notes) patch.waf_notes = notes
  }

  return (
    <Section title="WAF observation">
      <Stack spacing={1.5}>
        <Typography variant="body2" color="text.secondary">
          Operator-entered evidence about requests reaching the web application. A host can be Up while the application is Blocked.
        </Typography>
        {draft && canWrite ? (
          <Box component="form" onSubmit={(e) => {
            e.preventDefault()
            if (!save.isPending && Object.keys(patch).length) save.mutate(patch)
          }}>
            <Stack spacing={1.5}>
              <TextField size="small" label="Observed WAF product or signature"
                value={draft.observed_waf ?? ''} slotProps={{ htmlInput: { maxLength: 255 } }}
                helperText="Leave blank if no product or signature was identified."
                disabled={save.isPending}
                onChange={(e) => setEdit({ ...edit, draft: { ...draft, observed_waf: e.target.value } })} />
              <TextField select size="small" label="Application reachability"
                value={draft.reachability} helperText={REACHABILITY[draft.reachability].meaning}
                disabled={save.isPending}
                onChange={(e) => setEdit({ ...edit, draft: {
                  ...draft, reachability: e.target.value as TargetReachability,
                } })}>
                {REACHABILITY_OPTIONS.map(({ value, label }) => (
                  <MenuItem key={value} value={value}>{label}</MenuItem>
                ))}
              </TextField>
              <TextField size="small" label="WAF evidence notes" multiline minRows={2}
                helperText="Record the source, date, and what the evidence showed."
                value={draft.waf_notes ?? ''} disabled={save.isPending}
                onChange={(e) => setEdit({ ...edit, draft: { ...draft, waf_notes: e.target.value } })} />
              {save.isError && <Alert severity="error">{save.error.message}</Alert>}
              <Stack direction="row" spacing={1}>
                <Button type="submit" size="small" variant="contained"
                  disabled={save.isPending || !Object.keys(patch).length}>Save WAF observation</Button>
                <Button size="small" disabled={save.isPending} onClick={() => {
                  save.reset()
                  setEdit(null)
                }}>Cancel</Button>
              </Stack>
            </Stack>
          </Box>
        ) : (
          <>
            <Stack direction="row" spacing={2} useFlexGap sx={{ flexWrap: 'wrap', alignItems: 'baseline' }}>
              <Field label="Observed WAF product or signature">{target.observed_waf ?? 'Not recorded'}</Field>
              <Field label="Application reachability">{status.label} — {status.meaning}</Field>
            </Stack>
            <Field label="WAF evidence notes">
              <Box sx={{ whiteSpace: 'pre-wrap' }}>{target.waf_notes ?? 'None recorded.'}</Box>
            </Field>
            {canWrite && <Button size="small" variant="outlined" sx={{ alignSelf: 'start' }}
              onClick={() => {
                const { observed_waf, reachability, waf_notes } = target
                const original = { observed_waf, reachability, waf_notes }
                setEdit({ original, draft: original })
              }}>Edit WAF observation</Button>}
          </>
        )}
        {/* The evidence behind that summary, endpoint by endpoint. Its own
            records, never rolled up into the fields above and never
            editing them: the summary is what an operator concluded, and
            this is what was seen. Each record states its own capture and
            who wrote it. */}
        <WafEvidence project={project} host={target.host} target={target}
          canWrite={canWrite} />
      </Stack>
    </Section>
  )
}

function Body({ project, host, wafFirst, onVuln }: {
  project: string; host: string; wafFirst?: boolean
  /** Open a finding's own window. The row shows a severity
   *  and a title; everything an operator then wants --
   *  description, remediation, triage, the other hosts it is
   *  on -- lives in that window and nowhere else. */
  onVuln: (id: number) => void
}) {
  const { canWrite } = useAuth()
  const openTasks = useOpenTasks(project)
  const { data, isLoading, error } = useQuery({
    queryKey: ['target-detail', project, host],
    queryFn: () => api.targetDetail(project, host),
  })
  const intelTarget = useRouteParam('intelTarget')
  const intelFile = useRouteParam('intelFile')
  const intelLine = useRouteParam('intelLine')

  // Repository and cloud identifiers can contain slashes; the legacy
  // host-detail URL uses a path segment. Intel itself accepts the stable
  // target ID and rechecks the addressed project's access on every read.
  if (intelTarget && (data?.target.id === Number(intelTarget) || (error && host.includes('/')))) {
    const t = data?.target ?? { id: Number(intelTarget), host, notes: null }
    return <Stack spacing={1.5} sx={{ py: 1 }}>
      <Box><Button size="small" onClick={() => replace({ ...parse(window.location.pathname, window.location.search),
        intelTarget: undefined, intelFile: undefined, intelLine: undefined })}>Back to target details</Button></Box>
      <Typography variant="h6">Target Intel · {t.host}</Typography>
      <ViewBoundary>
        <Suspense fallback={<Typography role="status">Opening Target Intel…</Typography>}>
          <TargetIntel key={`${project}:${intelTarget}:${intelFile ?? ''}:${intelLine ?? ''}`} target={t}
            project={project} findings={data?.vulns ?? []} initialFile={intelFile ? Number(intelFile) : undefined}
            initialLine={intelLine ? Number(intelLine) : undefined} />
        </Suspense>
      </ViewBoundary>
    </Stack>
  }

  if (isLoading) {
    return <Box sx={{ display: 'grid', placeItems: 'center', py: 8 }}>
      <CircularProgress sx={{ color: neon.cyan }} />
    </Box>
  }
  if (error) {
    return <Typography sx={{ color: neon.red, py: 4 }}>{(error as Error).message}</Typography>
  }
  if (!data) return null

  const t = data.target
  const open = data.services.filter((s) => s.state === 'open')
  const other = data.services.filter((s) => s.state !== 'open')
  const vulns = [...data.vulns].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9))
  const waf = <WafObservationSection key={`${project}/${t.id}`} project={project}
    target={t} canWrite={canWrite(project)} />

  return (
    // Everything the host window has to say, in one column. Wrapping it
    // is not cosmetic: the WAF summary and the per-endpoint evidence
    // have an ORDER that depends on `wafFirst`, and a fragment cannot be
    // reordered without a box to hold the two places it can sit in.
    // `display: contents` was the first attempt and gave the children no
    // block box of their own -- the evidence section then measured zero
    // and the pane stopped scrolling. It is a plain column here.
    <Box sx={{ display: 'flex', flexDirection: 'column' }}>
      {wafFirst && waf}
      {/* ---- overview ---- */}
      <Box sx={{
        display: 'grid', gap: 2.5, p: 2, borderRadius: 1,
        gridTemplateColumns: 'repeat(auto-fill, minmax(165px, 1fr))',
        background: alpha(neon.bgDeep, 0.5),
        border: `1px solid ${alpha(neon.purple, 0.25)}`,
      }}>
        <Field label="Hostname">
          <Box sx={{ color: neon.pink, textShadow: glow(neon.pink, 0.4), fontWeight: 600 }}>
            {t.host}
            {t.kind === 'host' && <TargetTaskButton open={openTasks} label={t.host}
              scope={{ project, host: t.host }} />}
          </Box>
        </Field>
        {/* Every one of them, not the first. A host with an A record, a
            AAAA record and two more behind a load balancer has four
            addresses, and showing one made the other three invisible to
            anybody reading the modal — which is where somebody goes to
            find out what a host actually is. */}
        <Field label={t.ip_addresses.length > 1 ? 'IP Addresses' : 'IP Address'}>
          {t.ip_addresses.length
            ? <Stack spacing={0.2}>
                {t.ip_addresses.map((a) => <span key={a}>{a}</span>)}
              </Stack>
            : dash}
        </Field>
        <Field label="Operating System">
          {t.os
            ? <Stack
            direction="row"
            spacing={0.8}
            useFlexGap
            sx={{
              alignItems: "baseline",
              flexWrap: "wrap"
            }}>
                <span>{t.os}</span>
                {/* A fingerprint is a guess; printing the name alone turns an
                    87% match into a statement of fact. */}
                {t.os_accuracy != null && (
                  <Typography component="span" sx={{ fontSize: 10.5, color: neon.muted }}>
                    {t.os_accuracy}% match
                  </Typography>
                )}
              </Stack>
            : dash}
        </Field>
        <Field label="Project">
          <Box sx={{ color: neon.purple }}>{t.project_code}</Box>
        </Field>
        <Field label="Alive">
          {t.alive === null || t.alive === undefined ? (
            <Tooltip title="Not probed yet"><span>{dash}</span></Tooltip>
          ) : (
            <Box sx={{ color: t.alive ? neon.green : neon.red,
                       textShadow: glow(t.alive ? neon.green : neon.red, 0.5) }}>
              {t.alive ? 'UP' : 'DOWN'}
            </Box>
          )}
        </Field>
        <Field label="Hacked">
          {t.hacked
            ? <Box sx={{ color: neon.red, textShadow: glow(neon.red, 0.6) }}>💀 PWNED</Box>
            : dash}
        </Field>
        <Field label="Open Ports">
          <Box sx={{ color: neon.cyan, fontWeight: 700 }}>{t.total_ports}</Box>
        </Field>
        <Field label="Findings">
          <Stack direction="row" spacing={0.8} useFlexGap sx={{
            flexWrap: "wrap"
          }}>
            {(['critical', 'high'] as const).map((k) => {
              const n = k === 'critical' ? t.total_criticals : t.total_highs
              const c = SEV_COLOR[k]
              return <Chip key={k} size="small" label={`${k.slice(0, 4)} ${n}`} sx={{
                height: 19, fontSize: 10, bgcolor: alpha(c, n ? 0.18 : 0.05),
                color: n ? c : alpha(neon.muted, 0.5),
                border: `1px solid ${alpha(c, n ? 0.6 : 0.2)}`,
              }} />
            })}
            <Chip size="small" label={`all ${t.total_vulns}`} sx={{
              height: 19, fontSize: 10, bgcolor: alpha(neon.purple, 0.15),
              color: neon.text, border: `1px solid ${alpha(neon.purple, 0.45)}`,
            }} />
            <Chip size="small" label={`pocs ${t.total_pocs}`} sx={{
              height: 19, fontSize: 10, bgcolor: alpha(neon.green, t.total_pocs ? 0.16 : 0.05),
              color: t.total_pocs ? neon.green : alpha(neon.muted, 0.5),
              border: `1px solid ${alpha(neon.green, t.total_pocs ? 0.55 : 0.2)}`,
            }} />
          </Stack>
        </Field>
        {t.mac_address && (
          <Field label="MAC">
            <Stack
              direction="row"
              spacing={0.8}
              useFlexGap
              sx={{
                alignItems: "baseline",
                flexWrap: "wrap"
              }}>
              <span>{t.mac_address}</span>
              {t.mac_vendor && (
                <Typography component="span" sx={{ fontSize: 10.5, color: neon.muted }}>
                  {t.mac_vendor}
                </Typography>
              )}
            </Stack>
          </Field>
        )}
        {(() => {
          const alts = altHostnames(t.host, t.hostnames)
          return (
            <Field label="Hostnames">
              {alts.length === 0 ? dash : (
                <Box component="ul" sx={{ m: 0, pl: 2 }}>
                  {alts.map((n) => <li key={n}>{n}</li>)}
                </Box>
              )}
            </Field>
          )
        })()}
        {t.tags && <Field label="Other Names">{t.tags.split(',').join(', ')}</Field>}
      </Box>

      {t.extra?.tls && <TlsSection tls={t.extra.tls} />}
      {t.extra?.httpx && <FingerprintSection h={t.extra.httpx} />}

      {!wafFirst && waf}

      <Section title="Target Intel">
        {intelTarget && <Alert severity="warning">This Intel link names a different target. Its file was not opened.</Alert>}
        <Typography variant="body2" color="text.secondary">The target’s current picture, supporting references, and open questions.</Typography>
        {data.intel?.has_intel && <Typography variant="caption" color="text.secondary">{data.intel.file_count} {data.intel.file_count === 1 ? 'file' : 'files'}</Typography>}
        {data.intel?.readme_preview && <Box sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', mt: 0.5 }}>{data.intel.readme_preview}</Box>}
        <Button size="small" variant="outlined" sx={{ mt: 1 }} onClick={() => openTargetIntel(project, { target_id: t.id, host: t.host })}>Browse Intel</Button>
      </Section>

      {/* Legacy data stays visible, but Intel is where maintained synthesis belongs. */}
      <Section title="Repositories">
        <RepositoryLinks project={project} targetId={t.id} canWrite={canWrite(project)} />
      </Section>

      <Section title="Legacy Notes" count={t.notes ? 1 : 0}>
        <Box sx={{
          whiteSpace: 'pre-wrap', fontSize: 12.5, color: neon.text, lineHeight: 1.6,
          p: 1.5, borderRadius: 1, background: alpha(neon.bgDeep, 0.45),
          border: `1px solid ${alpha(neon.purple, 0.2)}`,
        }}>{t.notes}</Box>
      </Section>

      {/* ---- where it came from ----
          Shown for a managed resource whatever the answer, because
          for one of those it is the first question: a bucket is in no
          CIDR, nothing links to it and no port scan meets it, so the
          file that named it is the only reason it is here at all.
          For anything else, shown only when something recorded it. */}
      {(t.kind === 'cloud' || data.origins.length > 0) && (
        <Box sx={{ mt: 3 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'baseline', mb: 1 }}>
            <Typography sx={{
              fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.16em',
              textTransform: 'uppercase', color: neon.pink, textShadow: glow(neon.pink, 0.5),
            }}>Discovered In</Typography>
            <Typography sx={{ color: neon.muted, fontSize: 11 }}>
              {data.origins.length}
            </Typography>
          </Stack>
          {data.origins.length === 0 ? (
            // Not "found nowhere". Nobody wrote it down, and saying
            // the first when only the second is true is how a gap in
            // our own records comes to read as a fact about the asset.
            <Typography sx={{ color: alpha(neon.muted, 0.7), fontSize: 12.5 }}>
              Not recorded. Nothing wrote down where this came from — it was
              added by hand, loaded from an import, or created before
              provenance was kept. That is not the same as having been found
              nowhere.
            </Typography>
          ) : (
            <Table size="small">
              <TableHead><TableRow>
                {['Found In', 'File', 'On Page(s)'].map((h) =>
                  <TableCell key={h} sx={headSx}>{h}</TableCell>)}
              </TableRow></TableHead>
              <TableBody>
                {data.origins.map((o) => (
                  <TableRow key={o.id}>
                    <TableCell sx={{ ...cellSx, wordBreak: 'break-all' }}>
                      {o.asset_url ?? dash}
                    </TableCell>
                    <TableCell sx={{ ...cellSx, wordBreak: 'break-all' }}>
                      {o.file_path ?? dash}
                    </TableCell>
                    <TableCell sx={{ ...cellSx, wordBreak: 'break-all' }}>
                      {o.pages.length === 0
                        ? <Box component="span" sx={{ color: alpha(neon.muted, 0.7) }}>
                            no page recorded as loading it
                          </Box>
                        : <>
                            {o.pages.join(', ')}
                            {o.pages_total > o.pages.length && (
                              <Box component="span" sx={{ color: alpha(neon.muted, 0.7) }}>
                                {' '}+{o.pages_total - o.pages.length} more
                              </Box>
                            )}
                          </>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Box>
      )}

      {/* ---- credentials ---- */}
      <CredentialsSection project={project} host={host} creds={data.credentials} />

      {/* ---- dns ---- */}
      <DnsSection project={project} host={host} />

      {/* ---- ports ---- */}
      <Section title="Open Ports" count={open.length}>
        <Table size="small">
          <TableHead><TableRow>
            {['Port', 'Proto', 'Service', 'Product', 'Version', 'Notes'].map((h) =>
              <TableCell key={h} sx={headSx}>{h}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>
            {open.map((s) => (
              <TableRow key={s.id} hover>
                <TableCell sx={{ ...cellSx, color: neon.cyan, fontWeight: 700, whiteSpace: 'nowrap' }}>
                  {t.kind === 'host' && <TargetTaskButton open={openTasks}
                    label={`${t.host}:${s.port}/${s.protocol}`}
                    scope={{ project, host: t.host, port: s.port, protocol: s.protocol, service: s.name }} />}
                  {s.port}
                </TableCell>
                <TableCell sx={cellSx}>{s.protocol}</TableCell>
                <TableCell sx={{ ...cellSx,
                                 color: s.name === 'UNKNOWN' ? neon.yellow : neon.green }}>
                  {s.name || 'UNKNOWN'}
                  {Object.keys(s.scripts ?? {}).length > 0 && (
                    <Tooltip title={Object.keys(s.scripts).join(', ')}>
                      <Box component="span" sx={{ ml: 0.7, fontSize: 9.5, color: neon.cyan,
                                                  border: `1px solid ${alpha(neon.cyan, 0.45)}`,
                                                  borderRadius: 0.5, px: 0.4 }}>
                        nse {Object.keys(s.scripts).length}
                      </Box>
                    </Tooltip>
                  )}
                </TableCell>
                <TableCell sx={cellSx}>{s.product || ''}</TableCell>
                <TableCell sx={{ ...cellSx, color: neon.muted }}>{s.banner || ''}</TableCell>
                {/* An operator's note about the service, which used to be
                    jammed into the banner column. */}
                <TableCell sx={{ ...cellSx, color: alpha(neon.purple, 0.95),
                                 fontFamily: 'inherit', fontSize: 11.5 }}>
                  {s.notes || ''}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {other.length > 0 && (
          <Typography sx={{ mt: 1, fontSize: 11.5, color: alpha(neon.muted, 0.75) }}>
            {other.length} further port(s) recorded as closed or filtered.
          </Typography>
        )}
      </Section>

      {/* ---- vulns ---- */}
      <Section title="Vulnerabilities" count={vulns.length}>
        <Table size="small">
          <TableHead><TableRow>
            {['Severity', 'Title', 'Status', 'Port'].map((h) =>
              <TableCell key={h} sx={headSx}>{h}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>
            {vulns.map((v) => {
              const c = SEV_COLOR[v.severity] ?? neon.muted
              return (
                <TableRow key={v.id} hover
                  onClick={() => onVuln(v.id)}
                  sx={{ cursor: 'pointer',
                        '&:hover .vuln-title': { color: neon.cyan } }}>
                  <TableCell sx={{ ...cellSx, width: 92 }}>
                    <Box sx={{ color: c, textShadow: glow(c, 0.4), fontSize: 11,
                               letterSpacing: '0.06em' }}>{v.severity}</Box>
                  </TableCell>
                  <TableCell sx={cellSx}>
                    <Box className="vuln-title" sx={{ transition: 'color 120ms' }}>
                      {v.title}
                    </Box>
                  </TableCell>
                  <TableCell sx={{ ...cellSx, width: 86, color: neon.muted }}>{v.status}</TableCell>
                  <TableCell sx={{ ...cellSx, width: 70 }}>{v.port ?? ''}</TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </Section>

      {/* ---- pocs ---- */}
      <Section title="Proofs of Concept" count={data.pocs.length}>
        <Table size="small">
          <TableHead><TableRow>
            {['Title', 'Status', 'Exit', 'Path'].map((h) =>
              <TableCell key={h} sx={headSx}>{h}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>
            {data.pocs.map((p) => (
              <TableRow key={p.id} hover>
                <TableCell sx={cellSx}>{p.title}</TableCell>
                <TableCell sx={{ ...cellSx, width: 110,
                                 color: p.status === 'confirmed' ? neon.green : neon.yellow }}>
                  {p.status}
                </TableCell>
                {/* 0 reproduced, 1 not reproduced, 2 could not test */}
                <TableCell sx={{ ...cellSx, width: 60 }}>{p.exit_code ?? ''}</TableCell>
                <TableCell sx={{ ...cellSx, color: neon.muted }}>{p.path || ''}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Section>

      {/* ---- C2 callbacks ---- */}
      <Section title="C2 Callbacks" count={data.implants.length}>
        <Table size="small">
          <TableHead><TableRow>
            {['Framework', 'ID', 'User', 'Integrity', 'Process', 'Listener', 'Last seen']
              .map((h) => <TableCell key={h} sx={headSx}>{h}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>
            {data.implants.map((im) => {
              // SYSTEM/high is the thing a reader scans this table for.
              const ic = im.integrity === 'system' ? neon.red
                : im.integrity === 'high' ? neon.orange
                : im.integrity ? neon.muted : alpha(neon.muted, 0.4)
              return (
                <TableRow key={im.id} hover sx={{ opacity: im.active === false ? 0.5 : 1 }}>
                  <TableCell sx={{ ...cellSx, color: neon.pink }}>{im.framework}</TableCell>
                  <TableCell sx={{ ...cellSx, color: neon.muted }}>{im.implant_id}</TableCell>
                  <TableCell sx={cellSx}>
                    {im.domain ? `${im.domain}\\${im.user ?? ''}` : (im.user || dash)}
                  </TableCell>
                  <TableCell sx={{ ...cellSx, color: ic, textShadow: glow(ic, 0.4) }}>
                    {im.integrity || '—'}
                  </TableCell>
                  <TableCell sx={cellSx}>
                    {im.process || ''}{im.pid ? ` (${im.pid})` : ''}
                  </TableCell>
                  <TableCell sx={{ ...cellSx, color: neon.muted }}>{im.listener || ''}</TableCell>
                  <TableCell sx={{ ...cellSx, color: neon.muted }}>
                    {im.last_seen ? new Date(im.last_seen).toLocaleString() : '—'}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </Section>

      {/* ---- log book: what was tried, and how it went ---- */}
      <LogBook project={project} host={host} canWrite={canWrite(project)} onVuln={onVuln} />

      {/* ---- timeline ---- */}
      <Timeline project={project} host={host} canWrite={canWrite(project)} />
    </Box>
  );
}

export function HostModalProvider({ children }: { children: ReactNode }) {
  const [at, setAt] = useState<{ project: string; host: string; wafFirst?: boolean } | null>(null)
  const wafOpening = useRef<{ project: string; host: string } | null>(null)
  // The finding being read, on top of the host. Held here rather
  // than in `Body` so it survives the host dialog scrolling and so
  // closing it returns to the host rather than to the page.
  const [vuln, setVuln] = useState<number | null>(null)
  // Whether the target's agent session is open beside it. Remembered
  // per device rather than per host: someone working hosts with the
  // agent works the NEXT host with it too, and reopening it on every
  // click is the friction that stops a feature being used. The
  // session itself is the host's, on the server -- see TargetAgentPane.
  const [agentOn, toggleAgent, setAgentOn] = useStoredFlag('oddjob.host.agent', false)
  const ctx = useMemo<Ctx>(() => ({
    // The search half rides along: a finding read from another view's
    // table stays open when the host window opens on top of it.
    open: (project, host, opts) => {
      // The row's agent icon: open the host WITH its session showing.
      if (opts?.agent) setAgentOn(true)
      wafOpening.current = opts?.waf ? { project, host } : null
      push({ ...parse(window.location.pathname, window.location.search), project, host,
        intelTarget: undefined, intelFile: undefined, intelLine: undefined })
    },
    show: (project, host) => {
      const requested = wafOpening.current
      wafOpening.current = null
      setAt({ project, host, wafFirst: requested?.project === project && requested.host === host })
    },
    hide: () => {
      wafOpening.current = null
      setAt(null)
    },
    close: () => {
      const r = parse(window.location.pathname, window.location.search)
      // The host AND anything that was open on top of it. Closing the
      // window and leaving `?finding=` behind would reopen the finding
      // on the next render with nothing underneath it.
      delete r.host
      delete r.protocol
      delete r.port
      delete r.finding
      delete r.expand
      push(r)
    },
  }), [setAgentOn])

  return (
    <HostModalCtx.Provider value={ctx}>
      {children}
      <Dialog
        open={!!at} onClose={() => ctx.close()} maxWidth="xl" fullWidth scroll="paper"
        slotProps={{
          paper: {
            sx: {
              backgroundColor: alpha(neon.paper, 0.97),
              backgroundImage: 'none',
              border: `1px solid ${alpha(neon.pink, 0.45)}`,
              boxShadow: `0 0 50px ${alpha(neon.pink, 0.25)}`,
              // XXL: fill the viewport rather than MUI's default max width.
              width: '96vw', maxWidth: '1700px', height: '92vh',
            },
          },
        }}
      >
        <DialogTitle sx={{
          display: 'flex', alignItems: 'center', gap: 1, py: 1.4,
          borderBottom: `1px solid ${alpha(neon.pink, 0.3)}`,
        }}>
          <Typography sx={{
            fontFamily: `'Orbitron', sans-serif`, fontSize: 13, letterSpacing: '0.14em',
            color: neon.cyan, textShadow: glow(neon.cyan, 0.6),
          }}>TARGET</Typography>
          <Box sx={{ flex: 1 }} />
          {at && (
            <Tooltip title={agentOn
              ? 'Hide the agent. Its session stays with this host.'
              : 'Work this host with the agent. The session belongs to the '
                + 'host: it is the same conversation every time anyone opens '
                + 'it, and Ghost work queued from it can only target this '
                + 'machine.'}>
              <Button size="small" variant={agentOn ? 'contained' : 'outlined'}
                startIcon={<SmartToyIcon fontSize="small" />}
                onClick={toggleAgent}
                sx={{ fontSize: 11.5, mr: 1,
                      color: agentOn ? neon.bgDeep : neon.cyan,
                      bgcolor: agentOn ? neon.cyan : undefined,
                      borderColor: alpha(neon.cyan, 0.45),
                      '&:hover': { bgcolor: agentOn ? neon.cyan
                                                    : alpha(neon.cyan, 0.08) } }}>
                Agent
              </Button>
            </Tooltip>
          )}
          {at && <ShareButton project={at.project} host={at.host} />}
          {at && <MergeButton project={at.project} host={at.host}
                              onMerged={(h) => ctx.open(at.project, h)} />}
          <IconButton size="small" onClick={() => ctx.close()}
            sx={{ color: neon.muted, '&:hover': { color: neon.pink } }}>
            <CloseIcon fontSize="small" />
          </IconButton>
        </DialogTitle>
        <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
        {/* Split rather than stacked when the agent is open: the host's
            data on the left is what the conversation on the right is
            about, and both have to be readable at once. Each side
            scrolls on its own, so a long transcript does not push the
            services table out of view or the other way round. */}
        <DialogContent sx={agentOn
          ? {
            display: 'flex', p: 0, overflow: 'hidden',
            // ROW at md and up, COLUMN below it. Every child used to be
            // `flex: 1` while this content is `display: flex`, and its
            // default direction is row -- so below `md`, where the agent
            // pane becomes `width: 100%`, the two sat side by side in a
            // narrow dialog and the 520px pane squeezed the host's data
            // to 48px. That is the reported bug: at 420px wide the
            // Evidence section was a one-character column and the WAF
            // status and tests were out of reach, with the content
            // `overflow: hidden` there was nothing to scroll.
            flexDirection: { xs: 'column', md: 'row' },
          } : undefined}>
          {at && (agentOn ? (
            <>
              <Box sx={{
                flex: 1, minWidth: 0, overflow: 'auto', px: 3, py: 2,
                // Stacked: the data takes what is left ABOVE the agent
                // rather than its own intrinsic height, so the transcript
                // below it keeps its place and BOTH scroll.
                minHeight: 0,
              }}>
                 <Body project={at.project} host={at.host} wafFirst={at.wafFirst} onVuln={setVuln} />
              </Box>
              <Box sx={{
                width: { xs: '100%', md: 520 }, flexShrink: 0,
                // Stacked below `md`, the agent gets the SMALLER share:
                // 40%, with the host's data taking the rest above it.
                // Half and half was tried first and it left the evidence
                // list ending at "Saved exchange" on a 750px screen --
                // the data is the thing being read, and a transcript is
                // only useful once you have started one. Both panes
                // scroll; this only decides how much each shows before it
                // has to.
                height: { xs: '40%', md: 'auto' },
                borderLeft: { xs: 'none', md: `1px solid ${alpha(neon.cyan, 0.3)}` },
                borderTop: { xs: `1px solid ${alpha(neon.cyan, 0.3)}`, md: 'none' },
                minHeight: 0, display: 'flex', flexDirection: 'column',
                backgroundColor: alpha(neon.bgDeep, 0.6) }}>
                <ViewBoundary>
                  <Suspense fallback={<Typography role="status" sx={{ p: 2 }}>Opening agent pane…</Typography>}>
                    <TargetAgentPane project={at.project} host={at.host} />
                  </Suspense>
                </ViewBoundary>
              </Box>
            </>
          ) : (
            <Body project={at.project} host={at.host} wafFirst={at.wafFirst} onVuln={setVuln} />
          ))}
        </DialogContent>
      </Dialog>
      {/* Stacked ON the host window, not instead of it: closing the
          finding puts the operator back where they were. Mounted
          here rather than inside `Body` so it is not unmounted by
          the host dialog's own scroll container. */}
      {vuln !== null && <ViewBoundary key={vuln}><Suspense fallback={null}>
        <VulnModal id={vuln} onClose={() => setVuln(null)}
          onHost={(project, host) => { setVuln(null); setAt({ project, host }) }} />
      </Suspense></ViewBoundary>}
    </HostModalCtx.Provider>
  )
}
