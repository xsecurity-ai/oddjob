import { useEffect, useState } from 'react'
import {
  Alert, Autocomplete, type AutocompleteRenderInputParams, Box, Button, Chip, FormControlLabel, Stack, Switch,
  TextField, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type AutoscaleCloud, type AutoscaleDecision, type AutoscalePolicy,
  type AutoscalePolicyIn, type CloudProvider,
} from '../lib/api'
import { explainSplit, largestRemainder, setShare, withClouds } from '../lib/cloudSplit'
import { useAuth } from '../lib/auth'
import { effectiveKey } from './CloudAccountPanel'
import { SplitBar, cloudLook } from './SplitBar'
import { neon } from '../theme'

/** Refreshed by live events: the key starts with "ghost". */
export const policyKey = (project?: string) => ['ghost-autoscale-policy', project ?? '']

interface CloudDraft { enabled: boolean; cap: string; regions: string[]; type: string }
interface Draft {
  enabled: boolean
  auto: boolean
  min: string
  max: string
  hours: string
  shares: Partial<Record<CloudProvider, number>>
  clouds: Partial<Record<CloudProvider, CloudDraft>>
}

/** The clouds a draft uses, in the panel's order. */
export const enabledIn = (p: AutoscalePolicy, d: Draft): CloudProvider[] =>
  p.clouds.map((c) => c.provider).filter((k) => d.clouds[k]?.enabled)

export function draftOf(p: AutoscalePolicy): Draft {
  const on = p.clouds.filter((c) => c.enabled)
  return {
    enabled: p.enabled, auto: p.mode === 'auto',
    min: String(p.min), max: p.max === null ? '' : String(p.max), hours: String(p.hours),
    shares: withClouds(Object.fromEntries(on.map((c) => [c.provider, c.share])),
      on.map((c) => c.provider)),
    clouds: Object.fromEntries(p.clouds.map((c) => [c.provider, {
      enabled: c.enabled, cap: c.cap === null ? '' : String(c.cap),
      regions: c.regions, type: c.own_instance_type ?? '',
    }])),
  }
}

/** Turn one cloud on or off; the split stays at 100%. */
export function toggleCloud(p: AutoscalePolicy, d: Draft, k: CloudProvider, on: boolean): Draft {
  const next = { ...d, clouds: { ...d.clouds,
    [k]: { ...(d.clouds[k] as CloudDraft), enabled: on } } }
  return { ...next, shares: withClouds(d.shares, enabledIn(p, next)) }
}

/** The main switch. With no cloud chosen yet, it proposes every usable one:
 *  shown in the form, and nothing is launched before Save. */
export function toggleAll(p: AutoscalePolicy, d: Draft, on: boolean): Draft {
  // An empty maximum means the accounts' caps. Not what to start from: with
  // several accounts that is a lot of machines.
  let next = { ...d, enabled: on, max: on && !p.enabled && d.max === '' ? '10' : d.max }
  if (on && enabledIn(p, d).length === 0) {
    for (const c of p.clouds.filter((x) => x.usable)) {
      next = toggleCloud(p, next, c.provider, true)
    }
  }
  return next
}

const whole = (v: string, low: number, high: number) =>
  /^\d+$/.test(v.trim()) && Number(v) >= low && Number(v) <= high

export function problemsOf(p: AutoscalePolicy, d: Draft) {
  const caps = enabledIn(p, d).some((k) => {
    const cap = d.clouds[k]?.cap ?? ''
    return cap !== '' && !whole(cap, 1, 100)
  })
  const min = whole(d.min, 1, 100) ? '' : 'Whole number, 1 to 100.'
  return {
    min,
    max: d.max.trim() === '' ? ''
      : !whole(d.max, 2, 400) ? 'Whole number, 2 to 400, or empty.'
        : !min && Number(d.max) <= Number(d.min) ? 'Must be above the minimum.' : '',
    hours: Number(d.hours) >= 0.25 && Number(d.hours) <= 168 ? '' : '0.25 to 168.',
    clouds: d.enabled && enabledIn(p, d).length === 0 ? 'Enable at least one cloud.'
      : caps ? 'A cap is a whole number, 1 to 100, or empty.' : '',
  }
}

export function bodyOf(p: AutoscalePolicy, d: Draft): AutoscalePolicyIn {
  return {
    enabled: d.enabled, mode: d.auto ? 'auto' : 'manual', min: Number(d.min),
    max: d.max.trim() === '' ? null : Number(d.max), hours: Number(d.hours),
    clouds: p.clouds.map((c) => {
      const row = d.clouds[c.provider] as CloudDraft
      return {
        provider: c.provider, enabled: row.enabled,
        share: row.enabled ? d.shares[c.provider] ?? 0 : 0,
        cap: row.cap.trim() === '' ? null : Number(row.cap),
        regions: row.regions, instance_type: row.type.trim() || null,
      }
    }),
  }
}

/** Autoscaling over every cloud a project can use, or with no `project` the
 *  site default. One fleet: the size limits are for all clouds together, and
 *  the bar says which cloud gets how much of it.
 *
 *  Edits are a draft until Save, because saving can launch billable machines.
 */
export function AutoscalingPanel({ project, startOpen = false }:
  { project?: string; startOpen?: boolean }) {
  const qc = useQueryClient()
  const auth = useAuth()
  // The site default is only shown on the site admin's own page.
  const canEdit = project === undefined || auth.isAdmin(project)
  const { data: policy, error } = useQuery({
    queryKey: policyKey(project),
    queryFn: () => api.autoscalePolicy(project),
    enabled: project === undefined || auth.canWrite(project),
    refetchInterval: 30_000,
  })
  const [edited, setEdited] = useState<Draft | null>(null)
  const [open, setOpen] = useState(startOpen)
  // Another project's draft must not follow the operator there.
  useEffect(() => setEdited(null), [project])

  const done = (p: AutoscalePolicy) => {
    qc.setQueryData(policyKey(project), p)
    setEdited(null)
    if (project) void qc.invalidateQueries({ queryKey: effectiveKey(project) })
    // A changed site default changes every project that follows it.
    else void qc.invalidateQueries({ queryKey: ['ghost-autoscale-policy'] })
  }
  const save = useMutation({
    mutationFn: (body: AutoscalePolicyIn) => api.setAutoscalePolicy(project, body),
    onSuccess: done,
  })
  const drop = useMutation({
    mutationFn: () => api.dropAutoscalePolicy(project), onSuccess: done,
  })

  const tryNow = useMutation({
    mutationFn: (c: AutoscaleCloud) => api.tryCloudNow(project as string, c.provider),
  })

  if (error) {
    return (
      <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1.5 }}>
        Autoscaling could not be read: {(error as Error).message}
      </Typography>
    )
  }
  if (!policy) return null
  return (
    <PolicyPanel policy={policy} draft={edited ?? draftOf(policy)}
      dirty={edited !== null} site={project === undefined} project={project}
      canEdit={canEdit} open={open} onOpen={setOpen}
      busy={save.isPending || drop.isPending}
      failure={((save.error ?? drop.error) as Error | null)?.message}
      onChange={(d) => { save.reset(); setEdited(d) }}
      onReset={() => { save.reset(); setEdited(null) }}
      onSave={() => edited && save.mutate(bodyOf(policy, edited))}
      onDrop={() => drop.mutate()}
      trying={tryNow.isPending} tried={tryNow.isSuccess ? tryNow.variables : undefined}
      tryFailure={tryNow.error ? (tryNow.error as Error).message : undefined}
      onTry={project && canEdit ? (c) => tryNow.mutate(c) : undefined} />
  )
}

/** The panel from its data alone, so a test can render any state of it. */
export function PolicyPanel({ policy, draft, dirty, site, project, canEdit, open, onOpen,
  busy, failure, onChange, onReset, onSave, onDrop, onTry, trying, tried, tryFailure }: {
  policy: AutoscalePolicy; draft: Draft; dirty: boolean; site: boolean
  project?: string; canEdit: boolean; open: boolean; onOpen: (v: boolean) => void
  busy: boolean; failure?: string; onChange: (d: Draft) => void
  onReset: () => void; onSave: () => void; onDrop: () => void
  onTry?: (c: AutoscaleCloud) => void; trying?: boolean
  /** The cloud as it was when somebody asked: a new wait ends the message. */
  tried?: AutoscaleCloud; tryFailure?: string
}) {
  const any = policy.clouds.length > 0
  const on = policy.clouds.filter((c) => draft.clouds[c.provider]?.enabled)
  const names = on.map((c) => c.name)
  const shares = on.map((c) => draft.shares[c.provider] ?? 0)
  const actual = on.map((c) => c.actual)
  const running = actual.reduce((a, b) => a + b, 0)
  const bad = problemsOf(policy, draft)
  const invalid = !!(bad.min || bad.max || bad.hours || bad.clouds)
  const edit = canEdit && !busy
  const show = any && (open || dirty)
  const setShares = (list: number[]) => onChange({ ...draft,
    shares: Object.fromEntries(on.map((c, i) => [c.provider, list[i]])) })
  // Shown for the fleet there is, or before there is one, for a small one.
  const size = running || Math.max(Number(draft.min) || 1, 3)

  return (
    <Box component="section" aria-label="Autoscaling" sx={{
      border: `1px solid ${alpha(any ? neon.cyan : neon.muted, 0.25)}`,
      borderRadius: 1, p: 1.5, mb: 1.5, maxHeight: '60vh', overflowY: 'auto', flexShrink: 0,
    }}>
      <Stack direction="row" spacing={1.5} useFlexGap
        sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <FormControlLabel sx={{ m: 0 }}
          control={<Switch size="small" checked={draft.enabled} disabled={!edit || !any}
            onChange={(e) => {
              onOpen(true)
              onChange(toggleAll(policy, draft, e.target.checked))
            }} />}
          label={<Typography sx={{ fontSize: 13, fontWeight: 600 }}>
            {site ? 'Autoscaling, site default' : 'Autoscaling'}
          </Typography>} />
        <Typography sx={{ fontSize: 12, color: neon.muted }}>
          {!any ? 'Configure a cloud account to enable autoscaling.'
            : !policy.enabled ? 'Off'
              : site ? 'On' : `${policy.size} Ghost${policy.size === 1 ? '' : 's'}`
                + ` of ${policy.min} to ${policy.max ?? 'the accounts’ caps'}: `
                + policy.clouds.filter((c) => c.enabled || c.actual)
                  .map((c) => `${c.name} ${c.actual}`).join(', ')}
        </Typography>
        {!site && policy.source === 'site' && (
          <Chip size="small" variant="outlined" label="follows the site default"
            sx={{ height: 21, fontSize: 11, color: neon.muted }} />
        )}
        <Box sx={{ flex: 1 }} />
        {any && !dirty && (
          <Button size="small" aria-expanded={show} onClick={() => onOpen(!open)}>
            {open ? 'Hide' : 'Settings'}
          </Button>
        )}
        {dirty && (
          <>
            <Button size="small" disabled={busy} onClick={onReset}>Discard</Button>
            <Button size="small" variant="outlined" disabled={busy || invalid}
              onClick={onSave}>{busy ? 'Saving…' : 'Save'}</Button>
          </>
        )}
      </Stack>

      {failure && <Alert severity="error" sx={{ mt: 1, fontSize: 12 }}>{failure}</Alert>}
      {tryFailure && (
        <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>Not tried: {tryFailure}</Alert>
      )}
      {policy.server_url_problem && (
        <Alert severity="error" sx={{ mt: 1, fontSize: 12 }}>{policy.server_url_problem}</Alert>
      )}
      {policy.warning && (
        <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>{policy.warning}</Alert>
      )}

      {show && (
        <Stack spacing={1.5} sx={{ mt: 1.5 }}>
          {site && (
            <Typography sx={{ fontSize: 12, color: neon.muted }}>
              For every project with neither its own cloud account nor its own
              autoscaling settings. Each gets its own fleet of this size.
            </Typography>
          )}
          {policy.separate_fleets > 0 && (
            <Alert severity="info" sx={{ fontSize: 12 }}>
              {policy.separate_fleets} clouds are sized separately by their accounts’
              older settings. Saving here makes them one fleet, with the limits below.
            </Alert>
          )}
          <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: 'wrap' }}>
            <TextField label="Min Ghosts" size="small" value={draft.min} disabled={!edit}
              error={!!bad.min} helperText={bad.min || 'Over all clouds.'}
              onChange={(e) => onChange({ ...draft, min: e.target.value })}
              slotProps={{ htmlInput: { inputMode: 'numeric' } }} sx={{ width: 150 }} />
            <TextField label="Max Ghosts" size="small" value={draft.max} disabled={!edit}
              error={!!bad.max} helperText={bad.max || 'Empty: the accounts’ caps.'}
              onChange={(e) => onChange({ ...draft, max: e.target.value })}
              slotProps={{ htmlInput: { inputMode: 'numeric' } }} sx={{ width: 190 }} />
            <TextField label="Hours of work" size="small" value={draft.hours} disabled={!edit}
              error={!!bad.hours} helperText={bad.hours || 'Grow if the queue takes longer.'}
              onChange={(e) => onChange({ ...draft, hours: e.target.value })}
              slotProps={{ htmlInput: { inputMode: 'decimal' } }} sx={{ width: 220 }} />
          </Stack>

          <Box>
            <FormControlLabel sx={{ m: 0 }}
              control={<Switch size="small" checked={draft.auto} disabled={!edit}
                onChange={(e) => onChange({ ...draft, auto: e.target.checked })} />}
              label={<Typography sx={{ fontSize: 13 }}>
                Automatic: pick a cloud for each launch
              </Typography>} />
            {on.length === 0 ? (
              <Typography sx={{ fontSize: 12, color: neon.muted, mt: 0.5 }}>
                No cloud is enabled.
              </Typography>
            ) : draft.auto ? (running === 0 ? (
              <Typography sx={{ fontSize: 12, color: neon.muted, mt: 0.5 }}>
                {site ? 'Each project’s split is shown on its Ghosts page.'
                  : 'No Ghosts are running yet, so there is no split to show.'}
              </Typography>
            ) : (
              <SplitBar label="Where the Ghosts are now" parts={parts(on,
                largestRemainder(100, actual))} />
            )) : (
              <SplitBar label="Split between clouds" parts={parts(on, shares)}
                onChange={edit && on.length > 1 ? setShares : undefined} />
            )}
            {on.length > 0 && (
              <Typography sx={{ fontSize: 12, color: neon.muted }}>
                {draft.auto
                  ? 'Goes by address room, recent failures, spread, the region the work '
                    + 'needs, and estimated price. The bar shows where Ghosts are now.'
                  : `Ghosts are whole, so ${explainSplit(size, names, shares, actual)}. `
                    + 'A new split applies as Ghosts are launched and replaced; none is '
                    + 'stopped for it.'}
              </Typography>
            )}
          </Box>

          {bad.clouds && (
            <Typography role="alert" sx={{ fontSize: 12, color: neon.red }}>{bad.clouds}</Typography>
          )}
          <Stack spacing={1}>
            {policy.clouds.map((c) => {
              const i = on.indexOf(c)
              return (
                <CloudRow key={c.provider} cloud={c} project={project} edit={edit} site={site}
                  row={draft.clouds[c.provider] as CloudDraft} running={policy.enabled}
                  share={i < 0 || draft.auto ? null : shares[i]} only={on.length === 1}
                  onTry={onTry && (() => onTry(c))} trying={!!trying}
                  tried={tried?.provider === c.provider && tried.retry_at === c.retry_at}
                  onToggle={(v) => onChange(toggleCloud(policy, draft, c.provider, v))}
                  onRow={(row) => onChange({ ...draft,
                    clouds: { ...draft.clouds, [c.provider]: row } })}
                  onShare={(v) => setShares(setShare(shares, i, v))} />
              )
            })}
          </Stack>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            Prices are estimates from public list prices on {policy.prices.as_of}, without
            disks, addresses or traffic. An account’s own instance cap always applies and is
            never raised here.
          </Typography>

          {!site && policy.decisions.length > 0 && <Decisions list={policy.decisions} />}
          {edit && !dirty && (site ? policy.source === 'site'
            : policy.site_default && policy.source !== 'site') && (
            <Box>
              <Button size="small" onClick={onDrop}>
                {site ? 'Remove the site default' : 'Use the site default'}
              </Button>
            </Box>
          )}
        </Stack>
      )}
    </Box>
  )
}

const parts = (on: AutoscaleCloud[], shares: number[]) =>
  on.map((c, i) => ({ provider: c.provider, name: c.name, share: shares[i] }))

/** Keep the label up, so that the placeholder (what empty means) shows. */
const shrunk = (slots: AutocompleteRenderInputParams['slotProps']) => ({
  ...slots, inputLabel: { ...slots.inputLabel, shrink: true } })

function CloudRow({ cloud: c, project, edit, site, row, running, share, only, onToggle,
  onRow, onShare, onTry, trying, tried }: {
  cloud: AutoscaleCloud; project?: string; edit: boolean; site: boolean; row: CloudDraft
  running: boolean; share: number | null; only: boolean
  onToggle: (v: boolean) => void; onRow: (r: CloudDraft) => void
  onShare: (v: number) => void
  onTry?: () => void; trying: boolean; tried: boolean
}) {
  const { color, hatch } = cloudLook(c.provider)
  const why = c.behind ?? c.blocked
  // Suggestions only: the boxes take text, so a cloud that does not answer
  // does not stop anybody from saving.
  const ask = edit && row.enabled && !!project
  const { data: regions } = useQuery({
    queryKey: ['ghost-cloud-regions', project, c.provider],
    queryFn: () => api.cloudRegions(project as string, c.provider),
    enabled: ask, staleTime: 60_000,
  })
  const { data: types } = useQuery({
    queryKey: ['ghost-cloud-instance-types', project, c.provider, row.regions.join(',')],
    queryFn: () => api.cloudInstanceTypes(project as string, row.regions, c.provider),
    enabled: ask, staleTime: 60_000,
  })
  return (
    <Box sx={{ borderTop: `1px solid ${alpha(neon.muted, 0.25)}`, pt: 1 }}>
      <Stack direction="row" spacing={1} useFlexGap
        sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Switch size="small" checked={row.enabled} disabled={!edit || (!c.usable && !row.enabled)}
          onChange={(e) => onToggle(e.target.checked)}
          slotProps={{ input: { 'aria-label': `Use ${c.name}` } }} />
        <Box aria-hidden sx={{ width: 16, height: 16, borderRadius: 0.5,
          border: `1px solid ${color}`, backgroundColor: alpha(color, 0.25),
          backgroundImage: hatch }} />
        <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{c.name}</Typography>
        {share !== null && (
          <ShareBox name={c.name} value={share} disabled={!edit || only} onSet={onShare} />
        )}
        <Typography sx={{ fontSize: 12, color: neon.muted }}>
          {[
            !row.enabled ? (c.enabled ? 'off after saving' : c.usable || c.note !==
              'available, not enabled' ? c.note : 'the account is not complete')
              : !c.enabled ? 'on after saving' : null,
            site ? null : c.target !== null && c.enabled
              ? `${c.actual} running, target ${c.target}`
              : c.enabled || c.actual ? `${c.actual} running` : null,
            c.launching ? '1 launching' : null,
            c.draining ? `${c.draining} finishing` : null,
            c.by_hand ? `${c.by_hand} launched by hand` : null,
            c.scope === 'site' && !site ? 'site account' : null,
            c.account_cap !== null
              ? `account ${c.account_live} of ${c.account_cap}` : null,
            c.usd_per_hour !== null
              ? `about $${c.usd_per_hour.toFixed(3)}/h each (${c.instance_type})`
              : c.instance_type ? `price of ${c.instance_type} not known` : null,
          ].filter(Boolean).join(' · ')}
        </Typography>
      </Stack>
      {running && c.enabled && why && (
        <Typography sx={{ fontSize: 12, color: neon.yellow, mt: 0.5 }}>
          {c.behind ? 'Behind: ' : 'Not launching: '}{why}
          {c.waiting && c.retry_at
            && ` · next try ${new Date(c.retry_at).toLocaleTimeString()}`}
          {c.waiting && onTry && (
            <Button size="small" disabled={trying} onClick={onTry} sx={{ ml: 1, py: 0 }}
              title="One try, if the fleet needs a Ghost and is under its maximum. If it fails, the next wait is longer."
              aria-label={`Try ${c.name} now`}>Try now</Button>
          )}
          {c.waiting && tried && ' Asked for one try.'}
        </Typography>
      )}
      {row.enabled && (
        <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: 'wrap', mt: 1 }}>
          <TextField label="Cap" size="small" value={row.cap} disabled={!edit}
            onChange={(e) => onRow({ ...row, cap: e.target.value })}
            slotProps={{ htmlInput: { inputMode: 'numeric', 'aria-label': `${c.name} cap` },
              inputLabel: { shrink: true } }}
            placeholder="none" sx={{ width: 90 }} />
          <Autocomplete multiple freeSolo autoSelect size="small" value={row.regions}
            disabled={!edit} options={(regions?.regions ?? []).map((r) => r.region)}
            onChange={(_, v) => onRow({ ...row, regions: v.map((x) => x.trim()).filter(Boolean) })}
            renderInput={(p) => (
              <TextField {...p} label="Regions" slotProps={shrunk(p.slotProps)}
                placeholder={row.regions.length ? '' : 'any region with room'} />
            )}
            sx={{ minWidth: 220, flex: '1 1 220px', maxWidth: 420 }} />
          <Autocomplete freeSolo autoSelect size="small" value={row.type} disabled={!edit}
            options={(types?.types ?? []).map((t) => t.instance_type)}
            onChange={(_, v) => onRow({ ...row, type: v ?? '' })}
            renderInput={(p) => (
              <TextField {...p} label="Instance type" slotProps={shrunk(p.slotProps)}
                placeholder={row.type ? '' : `${c.instance_type ?? ''} (the account’s)`} />
            )}
            sx={{ minWidth: 200, flex: '1 1 200px', maxWidth: 300 }} />
        </Stack>
      )}
    </Box>
  )
}

/** One share as a number. Applied on Enter or on leaving the box, so that
 *  typing "45" does not pass through 4 and rebalance the others twice. */
function ShareBox({ name, value, disabled, onSet }: {
  name: string; value: number; disabled: boolean; onSet: (v: number) => void
}) {
  const [text, setText] = useState<string | null>(null)
  const commit = () => {
    if (text !== null && /^\d+$/.test(text.trim()) && Number(text) !== value) {
      onSet(Number(text))
    }
    setText(null)
  }
  return (
    <TextField size="small" value={text ?? String(value)} disabled={disabled}
      onChange={(e) => setText(e.target.value)} onBlur={commit}
      onKeyDown={(e) => { if (e.key === 'Enter') commit() }}
      slotProps={{ htmlInput: { inputMode: 'numeric', 'aria-label': `${name} percent`,
        style: { padding: '4px 6px', textAlign: 'right' } },
      input: { endAdornment: <Box component="span" sx={{ fontSize: 12 }}>%</Box> } }}
      sx={{ width: 72 }} />
  )
}

const VERB: Record<AutoscaleDecision['action'], string> = {
  launch: 'Launched', launching: 'Launching', failed: 'Failed', drain: 'Finishing',
  wait: 'Waiting',
}

function Decisions({ list }: { list: AutoscaleDecision[] }) {
  return (
    <Box component="details">
      <Box component="summary" sx={{ fontSize: 12, cursor: 'pointer' }}>
        Recent decisions ({list.length})
      </Box>
      <Stack component="ul" spacing={0.5} sx={{ m: 0, mt: 0.5, pl: 2 }}>
        {list.map((d, i) => (
          <Typography component="li" key={i} sx={{ fontSize: 12, overflowWrap: 'anywhere' }}>
            <Box component="span" sx={{ color: neon.muted }}>
              {new Date(d.at).toLocaleString()}{' '}
            </Box>
            <b>{VERB[d.action] ?? d.action}</b>
            {d.region ? ` (${d.region})` : ''}: {d.reason}
          </Typography>
        ))}
      </Stack>
    </Box>
  )
}
