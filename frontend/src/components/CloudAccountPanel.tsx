import { useEffect, useState } from 'react'
import {
  Alert, Autocomplete, Box, Button, Checkbox, CircularProgress, Dialog,
  DialogActions, DialogContent, DialogTitle, FormControlLabel, MenuItem,
  Paper, Stack, Switch, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type CloudAccessTest, type CloudAccount, type CloudAccountIn,
  type CloudEffective, type CloudProvider, type CloudProvisionResult, type CloudScope,
  type CloudTestIn,
} from '../lib/api'
import awsPolicy from '../lib/awsPolicy.json'
import awsPolicyIpv6 from '../lib/awsPolicyIpv6.json'
import { PROVIDERS, PROVIDER_FORMS, providerName } from '../lib/cloudProviders'
import { countFits, countHelper, regionChoice } from '../lib/cloudRegions'
import { neon, glow } from '../theme'

/**
 * Cloud accounts (AWS, DigitalOcean, Google Cloud, Azure), for ghosts
 * Oddjob launches itself. One account per provider per scope.
 *
 * Two scopes. The SITE account (Site Config, site admins) is what every
 * project provisions on unless it has its own; a PROJECT account (that
 * project's settings, project admins) overrides it for one engagement.
 * `CloudAccountEditor` edits either, by `scope`. Provisioning lives on
 * the Ghosts page (`CloudProvisionDialog`) and uses whichever applies.
 * The New Engagement dialog reuses the bare fields to set an override
 * with the project.
 *
 * The secret access key is write-only: the server says only whether one
 * is on file, so the field is never prefilled and an empty box means
 * "keep what is there".
 */

/** The form's own state. Strings throughout, because a number box being
 *  edited is a string until it is sent. */
export interface CloudDraft {
  provider: CloudProvider
  tenant_id: string
  subscription_id: string
  gcp_project: string
  access_key_id: string
  secret_key: string
  region: string
  instance_type: string
  ami_id: string
  subnet_id: string
  security_group_id: string
  key_name: string
  ghost_image: string
  server_url: string
  ghost_insecure: boolean
  ghost_auto_update: boolean
  ghost_ipv6: boolean
  ghost_memory_limit_mib: string
  max_instances: string
  rotate_minutes: string
  autoscale_enabled: boolean
  autoscale_hours: string
  autoscale_regions: string[]
  autoscale_min: string
  autoscale_max: string          // '' = no limit of its own
}

/** The server's defaults, so a blank form submits what a fresh account
 *  would have anyway. */
export const blankCloudDraft = (provider: CloudProvider = 'aws'): CloudDraft => ({
  provider, tenant_id: '', subscription_id: '', gcp_project: '',
  access_key_id: '', secret_key: '', region: PROVIDER_FORMS[provider].region,
  instance_type: PROVIDER_FORMS[provider].instanceType, ami_id: '', subnet_id: '',
  security_group_id: '', key_name: '', ghost_image: 'cr0n1cx/ghost:develop',
  server_url: '', ghost_insecure: false, ghost_auto_update: true, ghost_ipv6: false,
  ghost_memory_limit_mib: '',
  max_instances: '10', rotate_minutes: '10',
  autoscale_enabled: false, autoscale_hours: '0.25', autoscale_regions: [],
  autoscale_min: '1', autoscale_max: '',
})

export const draftFromAccount = (a: CloudAccount): CloudDraft => ({
  provider: a.provider as CloudProvider,
  tenant_id: a.tenant_id ?? '', subscription_id: a.subscription_id ?? '',
  gcp_project: a.gcp_project ?? '',
  access_key_id: a.access_key_id ?? '',
  secret_key: '',          // write-only; never comes back
  region: a.region, instance_type: a.instance_type,
  ami_id: a.ami_id ?? '', subnet_id: a.subnet_id ?? '',
  security_group_id: a.security_group_id ?? '', key_name: a.key_name ?? '',
  ghost_image: a.ghost_image, server_url: a.server_url ?? '',
  ghost_insecure: a.ghost_insecure,
  ghost_auto_update: a.ghost_auto_update,
  ghost_ipv6: a.ghost_ipv6,
  ghost_memory_limit_mib: a.ghost_memory_limit_mib == null ? '' : String(a.ghost_memory_limit_mib),
  max_instances: String(a.max_instances),
  rotate_minutes: String(a.rotate_minutes),
  autoscale_enabled: a.autoscale_enabled,
  autoscale_hours: String(a.autoscale_hours),
  autoscale_regions: a.autoscale_regions ?? [],
  autoscale_min: String(a.autoscale_min),
  autoscale_max: a.autoscale_max == null ? '' : String(a.autoscale_max),
})

/** What is wrong with the draft, or null. Mirrors the server's bounds so
 *  the operator hears about a typo before a 422 does. */
export function draftProblem(d: CloudDraft): string | null {
  const max = Number(d.max_instances)
  if (!Number.isInteger(max) || max < 1 || max > 100) {
    return 'Max instances must be a whole number from 1 to 100.'
  }
  const rot = Number(d.rotate_minutes)
  if (d.rotate_minutes.trim() === '' || !Number.isInteger(rot) || rot < 0 || rot > 1440) {
    return 'Rotation must be a whole number of minutes from 0 (off) to 1440.'
  }
  const memoryLimit = Number(d.ghost_memory_limit_mib)
  if (d.ghost_memory_limit_mib.trim() !== '' &&
      (!Number.isInteger(memoryLimit) || memoryLimit < 128 || memoryLimit > 1_048_576)) {
    return 'Ghost memory limit must be a whole number from 128 to 1,048,576 MiB, or blank for automatic.'
  }
  if (d.autoscale_enabled) {
    const hours = Number(d.autoscale_hours)
    if (d.autoscale_hours.trim() === '' || !(hours >= 0.25 && hours <= 168)) {
      return 'Scale-up threshold must be between 0.25 and 168 hours.'
    }
    const mn = Number(d.autoscale_min)
    if (!Number.isInteger(mn) || mn < 1 || mn > 100) {
      return 'Minimum fleet size must be a whole number from 1 to 100.'
    }
    if (d.autoscale_max.trim() !== '') {
      const mx = Number(d.autoscale_max)
      if (!Number.isInteger(mx) || mx < 1 || mx > 100) {
        return 'Maximum fleet size must be a whole number from 1 to 100, or blank for no limit.'
      }
      if (mx < mn) return 'Maximum fleet size must be at least the minimum.'
    }
  }
  return null
}

/** The PUT body. Blank optional fields go as null so clearing a box
 *  clears the setting; a blank secret is omitted so it keeps the one on
 *  file rather than wiping it. */
export function draftToBody(d: CloudDraft): CloudAccountIn {
  const opt = (s: string) => s.trim() || null
  return {
    ...(d.provider === 'azure' ? { tenant_id: opt(d.tenant_id),
      subscription_id: opt(d.subscription_id) } : {}),
    ...(d.provider === 'gcp' ? { gcp_project: opt(d.gcp_project) } : {}),
    access_key_id: opt(d.access_key_id),
    ...(d.secret_key.trim() ? { secret_key: d.secret_key.trim() } : {}),
    region: d.region.trim() || PROVIDER_FORMS[d.provider].region,
    instance_type: d.instance_type.trim() || PROVIDER_FORMS[d.provider].instanceType,
    ami_id: opt(d.ami_id),
    subnet_id: opt(d.subnet_id),
    security_group_id: opt(d.security_group_id),
    key_name: opt(d.key_name),
    ghost_image: d.ghost_image.trim() || 'cr0n1cx/ghost:develop',
    server_url: opt(d.server_url),
    ghost_insecure: d.ghost_insecure,
    ghost_auto_update: d.ghost_auto_update,
    ghost_ipv6: d.ghost_ipv6,
    ghost_memory_limit_mib: opt(d.ghost_memory_limit_mib) === null ? null : Number(d.ghost_memory_limit_mib),
    max_instances: Number(d.max_instances),
    rotate_minutes: Number(d.rotate_minutes),
    autoscale_enabled: d.autoscale_enabled,
    autoscale_hours: Number(d.autoscale_hours) || 0.25,
    autoscale_regions: d.autoscale_regions.map((r) => r.trim()).filter(Boolean),
    autoscale_min: Number(d.autoscale_min) || 1,
    autoscale_max: d.autoscale_max.trim() === '' ? null : Number(d.autoscale_max),
  }
}

/** The fields themselves, controlled. `secretSet` is what the server
 *  last said about the stored secret; undefined when there is no account
 *  yet (the New Engagement dialog). */
export function CloudAccountFields({ value, onChange, secretSet, disabled }: {
  value: CloudDraft
  onChange: (next: CloudDraft) => void
  secretSet?: boolean
  disabled?: boolean
}) {
  const f = (k: Exclude<keyof CloudDraft,
    'ghost_insecure' | 'ghost_auto_update' | 'autoscale_enabled' | 'autoscale_regions'>) => ({
    value: value[k],
    disabled,
    size: 'small' as const,
    fullWidth: true,
    onChange: (e: React.ChangeEvent<HTMLInputElement>) =>
      onChange({ ...value, [k]: e.target.value }),
  })
  const rot = Number(value.rotate_minutes)
  const form = PROVIDER_FORMS[value.provider]
  return (
    <Stack spacing={1.5}>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        {form.idLabel && <TextField label={form.idLabel}
          placeholder={value.provider === 'aws' ? 'AKIA…' : ''}
          autoComplete="off" {...f('access_key_id')} />}
        {value.provider === 'azure' && <>
          <TextField label="Tenant ID" autoComplete="off" {...f('tenant_id')} />
          <TextField label="Subscription ID" autoComplete="off" {...f('subscription_id')} />
        </>}
        {value.provider === 'gcp' && <TextField label="Project ID (optional)"
          placeholder="from the key file" autoComplete="off" {...f('gcp_project')} />}
        <TextField label={form.secretLabel}
          type={form.secretMultiline ? 'text' : 'password'}
          multiline={form.secretMultiline} rows={form.secretMultiline ? 3 : undefined}
          autoComplete="new-password" {...f('secret_key')}
          placeholder={secretSet ? '(unchanged)' : ''}
          helperText={secretSet === undefined
            ? 'Write-only — sealed on the server and never shown again.'
            : secretSet
              ? 'Set. Leave blank to keep it; type a new one to replace it.'
              : 'Not set. Provisioning needs it.'}
          slotProps={{ formHelperText: { sx: {
            color: secretSet === false ? neon.yellow : undefined } } }} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        <TextField label="Region" {...f('region')} />
        <TextField label="Instance type" {...f('instance_type')} />
        <TextField label="Ghost memory limit (MiB)" type="number"
          placeholder="Automatic" {...f('ghost_memory_limit_mib')}
          helperText="Go soft limit for new launches only. Blank uses 70% of instance RAM." />
        <TextField label="Max instances" type="number" {...f('max_instances')}
          helperText="Ceiling on live instances, 1–100." />
        <TextField label="Rotate IP every (minutes)" type="number"
          {...f('rotate_minutes')}
          helperText={rot === 0 ? '0 = off. A block still cycles on demand.'
                                : '0 = off. Max 1440.'} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        <TextField label={form.image} placeholder="latest, resolved at launch"
          {...f('ami_id')} />
        <TextField label={form.subnet} placeholder="default"
          {...f('subnet_id')} />
        {form.firewall && <TextField label={form.firewall} {...f('security_group_id')} />}
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        {form.key && <TextField label={form.key}
          helperText="Break-glass SSH. A ghost needs no inbound access."
          {...f('key_name')} />}
        <TextField label="Ghost image" {...f('ghost_image')} />
        <TextField label="Server URL (optional)"
          placeholder="https://… (this Oddjob's URL)"
          helperText="What the ghost dials home to, if not this address. Blank + http:// here is refused."
          {...f('server_url')} />
      </Stack>
      <Box>
        <FormControlLabel
          control={<Checkbox size="small" checked={value.ghost_insecure}
            disabled={disabled}
            onChange={(e) => onChange({ ...value, ghost_insecure: e.target.checked })} />}
          label={<Typography sx={{ fontSize: 13 }}>
            Ghosts skip TLS verification (self-signed Oddjob certificate)</Typography>} />
        <Typography sx={{ fontSize: 11, color: neon.muted, ml: 4, mt: -0.5 }}>
          Transport only: payloads stay sealed end to end and the server's
          identity stays pinned at enrollment. Leave off if the certificate is real.
        </Typography>
      </Box>
      <Box>
        <FormControlLabel
          control={<Checkbox size="small" checked={value.ghost_auto_update}
            disabled={disabled}
            onChange={(e) => onChange({ ...value, ghost_auto_update: e.target.checked })} />}
          label={<Typography sx={{ fontSize: 13 }}>
            Keep provisioned ghosts on the newest image automatically</Typography>} />
        <Typography sx={{ fontSize: 11, color: neon.muted, ml: 4, mt: -0.5 }}>
          A scoped watchtower runs beside each ghost and recreates it when a
          newer image is published. The ghost keeps its identity and spool;
          a scan in flight at the swap is re-run. Off pins each ghost to the
          image it launched with.
        </Typography>
      </Box>
      <Box>
        <FormControlLabel
          control={<Checkbox size="small" checked={value.ghost_ipv6}
            disabled={disabled}
            onChange={(e) => onChange({ ...value, ghost_ipv6: e.target.checked })} />}
          label={<Typography sx={{ fontSize: 13 }}>
            Give new ghosts IPv6 as well</Typography>} />
        <Typography sx={{ fontSize: 11, color: neon.muted, ml: 4, mt: -0.5 }}>
          Targets with only an IPv6 address need this. It may add a network to
          the account and needs the extra permissions in the documentation; the
          networks you have are not changed. If it cannot be set up, the ghost
          launches with IPv4 only and says why.
        </Typography>
      </Box>
      <Box sx={{ border: `1px solid ${alpha(neon.cyan, 0.25)}`, borderRadius: 1,
        p: 1.5, mt: 0.5 }}>
        <FormControlLabel
          control={<Switch size="small" checked={value.autoscale_enabled}
            disabled={disabled}
            onChange={(e) => onChange({ ...value, autoscale_enabled: e.target.checked })} />}
          label={<Typography sx={{ fontSize: 13, fontWeight: 600 }}>
            Autoscale the fleet to fit the work</Typography>} />
        <Typography sx={{ fontSize: 11, color: neon.muted, ml: 0.5, mb: 1 }}>
          Launch a ghost when clearing the queue would take longer than the
          threshold; drain idle ones as the work winds down. Never below the
          minimum, never past the account's max-instances ceiling. This sizes
          this one cloud, and only until an autoscaling policy (Ghosts page, or
          the site default) covers the project: that one sizes all its clouds
          together, and these fields are then not used.
        </Typography>
        {value.autoscale_enabled && <Stack spacing={1.5}>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
            <TextField label="Scale up when work exceeds (hours)" type="number"
              {...f('autoscale_hours')}
              helperText="Scale down at 30 min of work left or 15 min idle (fixed)." />
            <TextField label="Min fleet size" type="number" {...f('autoscale_min')}
              helperText="At least 1. Kept even with no work." />
            <TextField label="Max fleet size" type="number" {...f('autoscale_max')}
              helperText="Blank = no limit (max instances still caps)." />
          </Stack>
          <Autocomplete multiple freeSolo disableCloseOnSelect
            size="small" options={value.provider === 'aws' ? COMMON_AWS_REGIONS : []}
            value={value.autoscale_regions} disabled={disabled}
            onChange={(_, v) => onChange({ ...value,
              autoscale_regions: (v as string[]).map((r) => r.trim()).filter(Boolean) })}
            renderInput={(params) => <TextField {...params} label="Autoscale regions"
              helperText="Leave empty for all regions the account has enabled." />} />
        </Stack>}
      </Box>
    </Stack>
  )
}

/** A short list of common AWS regions to seed the autoscale-regions picker.
 *  It is freeSolo, so any region the account has enabled can still be typed. */
export const COMMON_AWS_REGIONS = [
  'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
  'ca-central-1', 'eu-west-1', 'eu-west-2', 'eu-central-1',
  'ap-south-1', 'ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1',
  'sa-east-1',
]

/** The least the key needs. The policy is lib/awsPolicy.json, and
 *  backend/tests/test_cloud_policy.py holds docs/cloud-permissions.md to
 *  the same one. */
export const CLOUD_IAM_POLICY = JSON.stringify(awsPolicy, null, 2)
/** On top of it, only while "Give new ghosts IPv6" is on. */
export const CLOUD_IAM_POLICY_IPV6 = JSON.stringify(awsPolicyIpv6, null, 2)

function AccessResult({ r }: { r: CloudAccessTest }) {
  return (
    <Alert severity={r.ok ? 'success' : 'error'} sx={{ mt: 1.5, fontSize: 12 }}>
      {r.ok ? (
        <>
          <Box>Key works — account {r.account} ({r.region})</Box>
          <Box sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 11.5 }}>{r.arn}</Box>
          <Box sx={{ color: neon.muted }}>
            {r.eip_quota !== undefined
              ? `Addresses: ${r.eip_in_use ?? '?'} of ${r.eip_quota} in use, room for ${r.eip_room}.`
              : r.eip_note}
          </Box>
        </>
      ) : (
        <>
          <Box>The provider refused the credential{r.error_code ? ` (${r.error_code})` : ''}.</Box>
          {r.message && <Box sx={{ color: neon.muted }}>{r.message}</Box>}
        </>
      )}
      {r.server_url !== undefined && <ServerCheck r={r} />}
    </Alert>
  )
}

/** The server-URL half of Test access: can this server reach what the
 *  ghosts will dial, and does its certificate verify. */
function ServerCheck({ r }: { r: CloudAccessTest }) {
  const mono = { fontFamily: 'ui-monospace, monospace', fontSize: 11.5 }
  return (
    <Box sx={{ mt: 0.8 }}>
      <Box sx={{ color: r.server_reachable ? neon.green : neon.yellow }}>
        Server URL{' '}
        <Box component="span" sx={mono}>{r.server_url}</Box>
        {r.server_url_explicit ? '' : ' (not set; this address)'}
        {r.server_reachable
          ? ` answers${r.server_status ? ` (HTTP ${r.server_status})` : ''}`
          : ' did not answer'}
        {r.ghost_insecure ? ', TLS unverified' : ''}.
      </Box>
      {!r.server_reachable && r.server_error && (
        <Box sx={{ color: neon.muted }}>{r.server_error}</Box>
      )}
      {r.cert_verifies === false && !r.ghost_insecure && (
        <Box sx={{ color: neon.yellow }}>
          Its certificate does not verify — tick "Ghosts skip TLS verification"
          and save, or ghosts will fail the handshake.
        </Box>
      )}
      {r.cert_verifies === true && r.ghost_insecure && (
        <Box sx={{ color: neon.muted }}>
          Its certificate verifies; skipping TLS verification is not needed.
        </Box>
      )}
    </Box>
  )
}

function ProvisionResult({ r }: { r: CloudProvisionResult }) {
  return (
    <Alert severity={r.failed ? (r.launched ? 'warning' : 'error') : 'success'}
      sx={{ fontSize: 12 }}>
      <Box sx={{ mb: r.agents.length ? 0.6 : 0 }}>
        Launched {r.launched}{r.failed ? `, ${r.failed} failed` : ''}
        {r.region ? ` in ${r.region}` : ''}, dialing{' '}
        <Box component="span" sx={{ fontFamily: 'ui-monospace, monospace' }}>
          {r.server_url}</Box>
        {r.ghost_insecure ? ' with TLS verification off' : ''}.
      </Box>
      {r.agents.map((a) => (
        <Box key={a.id} sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 11.5 }}>
          {a.name} — {a.state ?? '?'}{a.ip ? ` · ${a.ip}` : ''}
          {a.note ? <Box component="span" sx={{ color: neon.muted }}> · {a.note}</Box> : null}
        </Box>
      ))}
    </Alert>
  )
}

/** The query key for one scope's stored account. */
const accountKey = (scope: CloudScope, provider: CloudProvider, project?: string) =>
  scope === 'site' ? ['site-cloud', provider] : ['ghost-cloud', project, provider]

/** The query key for a project's effective account (what a provision
 *  would use). Invalidated whenever either scope changes. */
export const effectiveKey = (project: string, provider?: CloudProvider) =>
  ['ghost-cloud-effective', project, ...(provider ? [provider] : [])]

/**
 * Edit one account in place, for a settings page: the site account
 * (`scope="site"`) or one project's override (`scope="project"`).
 * Site admin for the first, project admin for the second -- the caller
 * renders it only for them, and the server refuses everyone else.
 */
export function CloudAccountEditor({ scope, project }: {
  scope: CloudScope; project?: string
}) {
  const [provider, setProvider] = useState<CloudProvider>('aws')
  return (
    <Stack spacing={1.5}>
      <TextField select size="small" label="Cloud provider" value={provider}
        sx={{ maxWidth: 260 }}
        onChange={(e) => setProvider(e.target.value as CloudProvider)}>
        {PROVIDERS.map((p) => (
          <MenuItem key={p} value={p}>{PROVIDER_FORMS[p].name}</MenuItem>))}
      </TextField>
      {/* Keyed: switching provider starts a fresh form, so one provider's
          typed secret can never be saved to another. */}
      <ProviderAccountEditor key={provider} scope={scope} project={project}
        provider={provider} />
    </Stack>
  )
}

function ProviderAccountEditor({ scope, project, provider }: {
  scope: CloudScope; project?: string; provider: CloudProvider
}) {
  const qc = useQueryClient()
  const form = PROVIDER_FORMS[provider]
  const key = accountKey(scope, provider, project)
  const isSite = scope === 'site'
  const { data: acct, isLoading, error } = useQuery({
    queryKey: key,
    queryFn: () => (isSite ? api.siteCloudAccount(provider)
      : api.cloudAccount(project as string, provider)),
    enabled: isSite || !!project,
  })
  // For a project: what it falls back to with no override, so the page
  // can say "using the site account" rather than "nothing is set".
  const eff = useQuery({
    queryKey: effectiveKey(project ?? '', provider),
    queryFn: () => api.cloudEffective(project as string, provider),
    enabled: !isSite && !!project,
  })
  const [draft, setDraft] = useState<CloudDraft | null>(null)
  // A project with no override shows the site account it is using and an
  // explicit "Set an override" rather than an empty form, which would
  // read as "this project has no AWS account" when it does.
  const [overriding, setOverriding] = useState(false)
  const [confirmRemove, setConfirmRemove] = useState(false)
  const [showPolicy, setShowPolicy] = useState(false)

  // Seed the form once the account (or its absence) is known. Only
  // once: an SSE refetch mid-edit must not overwrite what is being typed.
  useEffect(() => {
    if (isLoading || draft) return
    setDraft(acct ? draftFromAccount(acct) : blankCloudDraft(provider))
  }, [acct, isLoading, draft, provider])

  const refresh = () => {
    if (isSite) {
      // Every project's effective account may have changed.
      void qc.invalidateQueries({ queryKey: ['ghost-cloud-effective'] })
    } else if (project) {
      void qc.invalidateQueries({ queryKey: effectiveKey(project) })
      void qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
    }
  }
  const save = useMutation({
    mutationFn: (d: CloudDraft) => (isSite
      ? api.setSiteCloudAccount(provider, draftToBody(d))
      : api.setCloudAccount(project as string, provider, draftToBody(d))),
    onSuccess: (a) => {
      qc.setQueryData(key, a)
      setDraft(draftFromAccount(a))
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: () => (isSite ? api.deleteSiteCloudAccount(provider)
                              : api.deleteCloudAccount(project as string, provider)),
    onSuccess: () => {
      qc.setQueryData(key, null)
      setDraft(blankCloudDraft(provider))
      setConfirmRemove(false)
      setOverriding(false)
      refresh()
    },
  })
  // Test what is in the form: typed values win, blanks fall back to what
  // the server has stored (the secret above all, which it never sends).
  const test = useMutation({
    mutationFn: (d: CloudDraft) => {
      const body: CloudTestIn = {
        ...(d.tenant_id.trim() ? { tenant_id: d.tenant_id.trim() } : {}),
        ...(d.subscription_id.trim() ? { subscription_id: d.subscription_id.trim() } : {}),
        ...(d.gcp_project.trim() ? { gcp_project: d.gcp_project.trim() } : {}),
        ...(d.access_key_id.trim() ? { access_key_id: d.access_key_id.trim() } : {}),
        ...(d.secret_key.trim() ? { secret_key: d.secret_key.trim() } : {}),
        ...(d.region.trim() ? { region: d.region.trim() } : {}),
      }
      return isSite ? api.testSiteCloudAccess(provider, body)
                    : api.testCloudAccess(project as string, provider, body)
    },
  })

  const problem = draft ? draftProblem(draft) : null
  const usingSite = !isSite && !acct && !isLoading
  const showForm = isSite || !!acct || overriding
  const siteEff = usingSite && eff.data?.configured && eff.data.scope === 'site'
    ? eff.data : null

  return (
    <Paper elevation={0} sx={{
      p: 2.5, backgroundColor: alpha(neon.paper, 0.75), backdropFilter: 'blur(6px)',
      border: `1px solid ${alpha(neon.purple, 0.3)}`,
    }}>
      <Typography sx={{
        fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.16em',
        textTransform: 'uppercase', color: neon.cyan, textShadow: glow(neon.cyan, 0.5), mb: 1.5,
      }}>
        {form.name} account{isSite ? '' : ' (overrides site)'}
      </Typography>
      <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1.5 }}>
        {isSite
          ? `Ghosts deployed on ${form.name} run on this account and bill to it, for `
            + `every project that has no ${form.name} account of its own. Its instance `
            + 'ceiling is shared by all of them.'
          : `Ghosts deployed on ${form.name} for ${project} run on this account instead `
            + 'of the site account. Remove the override to go back to the site account.'}
        {' '}The secret is sealed on the server and never shown again. It needs
        only the permissions to run instances and their addresses{' '}
        <Box component="span" onClick={() => setShowPolicy(!showPolicy)}
          sx={{ color: neon.cyan, cursor: 'pointer', textDecoration: 'underline' }}>
          {showPolicy ? '(hide permissions)' : '(show permissions)'}
        </Box>.
      </Typography>
      {showPolicy && (
        <Box component="pre" sx={{ fontSize: 11, color: neon.text, mb: 1.5, p: 1,
          overflowX: 'auto', border: `1px solid ${alpha(neon.cyan, 0.2)}` }}>
          {provider === 'aws'
            ? `${CLOUD_IAM_POLICY}\n\nFor IPv6, also:\n${CLOUD_IAM_POLICY_IPV6}`
            : form.permissions}
        </Box>
      )}
      {error ? <Alert severity="error" sx={{ mb: 1.5 }}>{String(error)}</Alert> : null}

      {usingSite && (
        <Alert severity={siteEff ? 'info' : 'warning'} variant="outlined"
          sx={{ mb: 1.5, fontSize: 12 }}
          action={!overriding && (
            <Button size="small" onClick={() => setOverriding(true)}
              sx={{ color: neon.cyan, whiteSpace: 'nowrap' }}>
              Set an override
            </Button>
          )}>
          {siteEff
            ? <>Using the site account: {siteEff.instance_type} in {siteEff.region},
                dialing {siteEff.effective_server_url ?? '?'}
                {siteEff.usable ? '' : ' (its secret needs re-entering in Site Config)'}.
                {' '}Ghost memory limit: {siteEff.ghost_memory_limit_mib == null
                  ? 'automatic' : `${siteEff.ghost_memory_limit_mib} MiB`}.
                {' '}{siteEff.live_instances ?? 0} of {siteEff.max_instances} instance(s)
                live across all projects using it.</>
            : `No ${form.name} site account is configured and this project has none of `
              + `its own, so ${form.name} cannot be deployed to. Set an override here, `
              + 'or ask a site admin to add one in Site Config.'}
        </Alert>
      )}

      {acct && (
        <Typography sx={{ fontSize: 12, color: neon.text, mb: 1.5 }}>
          {acct.live_instances} live instance(s) of at most {acct.max_instances}
          {isSite ? ' (across all projects using it)' : ''}
          {' · '}secret{' '}
          <Box component="span" sx={{ color: acct.secret_set ? neon.green : neon.yellow }}>
            {acct.secret_set ? 'set' : 'not set'}
          </Box>
          {' · '}IP rotation{' '}
          {acct.rotate_minutes ? `every ${acct.rotate_minutes} min` : 'off'}
          {' · '}autoscale{' '}
          <Box component="span" sx={{ color: acct.autoscale_enabled ? neon.green : neon.muted }}>
            {acct.autoscale_enabled
              ? `on (${acct.autoscale_min}–${acct.autoscale_max ?? '∞'}, >${acct.autoscale_hours}h)`
              : 'off'}
          </Box>
          {acct.effective_server_url && (
            <>{' · '}ghosts dial{' '}
              <Box component="span" sx={{ fontFamily: 'ui-monospace, monospace',
                color: acct.server_url_problem ? neon.yellow : neon.cyan }}>
                {acct.effective_server_url}</Box></>
          )}
        </Typography>
      )}
      {acct?.server_url_problem && (
        <Alert severity="warning" sx={{ mb: 1.5, fontSize: 12 }}>{acct.server_url_problem}</Alert>
      )}

      {showForm && draft && (
        <CloudAccountFields value={draft} onChange={setDraft}
          secretSet={acct ? acct.secret_set : undefined}
          disabled={save.isPending} />
      )}
      {showForm && problem && draft && (
        <Alert severity="warning" sx={{ mt: 1.5, fontSize: 12 }}>{problem}</Alert>
      )}
      {save.error ? <Alert severity="error" sx={{ mt: 1.5, fontSize: 12 }}>
        {String(save.error)}</Alert> : null}
      {save.isSuccess && !save.isPending && (
        <Alert severity="success" sx={{ mt: 1.5, fontSize: 12 }}>Saved.</Alert>
      )}
      {remove.error ? <Alert severity="error" sx={{ mt: 1.5, fontSize: 12 }}>
        {String(remove.error)}</Alert> : null}
      {test.error ? <Alert severity="error" sx={{ mt: 1.5, fontSize: 12 }}>
        {String(test.error)}</Alert> : null}
      {test.data && !test.isPending && <AccessResult r={test.data} />}

      {confirmRemove && acct && (
        <Alert severity="warning" sx={{ mt: 2, fontSize: 12 }}
          action={
            <Stack direction="row" spacing={0.5}>
              <Button size="small" onClick={() => setConfirmRemove(false)}
                sx={{ color: neon.muted }}>Cancel</Button>
              <Button size="small" disabled={remove.isPending}
                onClick={() => remove.mutate()} sx={{ color: neon.red }}>
                {remove.isPending ? 'Removing…' : 'Remove'}
              </Button>
            </Stack>
          }>
          {isSite ? 'Forget the site account? Projects without their own then have none.'
                  : 'Remove this override? The project goes back to the site account.'}
          {acct.live_instances > 0
            ? ` ${acct.live_instances} instance(s) launched on it keep running and billing, `
              + 'and Oddjob can no longer cycle or terminate them. Kill them first.'
            : ' Nothing is running on it.'}
        </Alert>
      )}

      {showForm && (
        <Stack direction="row" spacing={1} sx={{ mt: 2, alignItems: 'center' }}>
          {acct && (
            <Button size="small" onClick={() => setConfirmRemove(true)}
              disabled={remove.isPending} sx={{ color: neon.red, mr: 'auto' }}>
              {isSite ? 'Remove site account' : 'Remove override'}
            </Button>
          )}
          {!acct && overriding && (
            <Button size="small" onClick={() => setOverriding(false)}
              sx={{ color: neon.muted, mr: 'auto' }}>
              Cancel
            </Button>
          )}
          <Box sx={{ flex: 1 }} />
          <Button size="small" variant="outlined" disabled={!draft || test.isPending}
            onClick={() => draft && test.mutate(draft)}
            sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.5) }}>
            {test.isPending ? 'Testing…' : 'Test access'}
          </Button>
          <Button size="small" variant="outlined"
            disabled={!draft || !!problem || save.isPending}
            onClick={() => draft && save.mutate(draft)}
            sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5) }}>
            {save.isPending ? 'Saving…' : `Save ${form.name} account`}
          </Button>
        </Stack>
      )}
    </Paper>
  )
}

/**
 * The Ghosts page's "Deploy to the cloud": launch on the EFFECTIVE account.
 * Only opened when one is configured; the caller alerts otherwise. Admin
 * on the project -- the server refuses anyone else.
 *
 * The region is chosen here from every region the account can launch in,
 * each with its free Elastic IPs. That number is a hard cap: one ghost,
 * one Elastic IP, and the server refuses (409) a count past it whatever
 * this dialog shows.
 */
export function CloudProvisionDialog({ project, effective, onClose }: {
  project: string; effective: CloudEffective; onClose: () => void
}) {
  const [provider, setProvider] = useState<CloudProvider>(effective.provider ?? 'aws')
  const chosen = useQuery({
    queryKey: effectiveKey(project, provider),
    queryFn: () => api.cloudEffective(project, provider),
    enabled: provider !== (effective.provider ?? 'aws'),
  })
  const eff = provider === (effective.provider ?? 'aws') ? effective : chosen.data
  const picker = (effective.providers?.length ?? 0) > 1 && (
    <TextField select size="small" label="Cloud provider" value={provider}
      sx={{ minWidth: 220, mb: 1.5, mt: 0.5 }}
      onChange={(e) => setProvider(e.target.value as CloudProvider)}>
      {effective.providers?.map((p) => (
        <MenuItem key={p.provider} value={p.provider}>{p.name}</MenuItem>))}
    </TextField>
  )
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>
        Deploy with {providerName(provider)} — {project}</DialogTitle>
      {/* Keyed: region and result belong to one provider. */}
      {eff ? <ProvisionForm key={provider} project={project} provider={provider}
        effective={eff} picker={picker} onClose={onClose} />
        : <DialogContent>{picker}<CircularProgress size={16} /></DialogContent>}
    </Dialog>
  )
}

function ProvisionForm({ project, provider, effective, picker, onClose }: {
  project: string; provider: CloudProvider; effective: CloudEffective
  picker: React.ReactNode; onClose: () => void
}) {
  const qc = useQueryClient()
  const form = PROVIDER_FORMS[provider]
  const home = effective.region ?? ''
  const [count, setCount] = useState('1')
  const [region, setRegion] = useState(home)
  const provision = useMutation({
    mutationFn: (n: number) => api.provisionCloud(
      project, n, region && region !== home ? region : undefined, provider),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
      void qc.invalidateQueries({ queryKey: effectiveKey(project) })
      void qc.invalidateQueries({ queryKey: ['ghost-cloud-regions', project] })
    },
  })
  // Every enabled region with its Elastic IP room, read from AWS (and
  // cached on the server for a minute): not refetched on fleet events.
  const regions = useQuery({
    queryKey: ['ghost-cloud-regions', project, provider],
    queryFn: () => api.cloudRegions(project, provider),
    enabled: effective.configured && effective.usable,
    staleTime: 60_000,
    retry: false,
  })
  const choices = (regions.data?.regions ?? []).map((r) => regionChoice(r, form.ipNoun))
  const chosen = choices.find((c) => c.region === region)
  const free = chosen?.free ?? null
  const n = Number(count)
  const countOk = countFits(n, free)
  const canProvision = effective.configured && effective.usable
    && !effective.server_url_problem && !!chosen?.available
  const away = !!region && region !== home
  const mono = { fontFamily: 'ui-monospace, monospace' }

  return (
    <>
      <DialogContent>
        {picker}
        <Typography sx={{ fontSize: 12.5, color: neon.text, mb: 1 }}>
          On the{' '}
          <Box component="span" sx={{ color: neon.cyan }}>
            {effective.scope === 'project' ? "project's own" : 'site'}
          </Box>{' '}
          {form.name} account: {effective.instance_type}, default region{' '}
          <Box component="span" sx={mono}>{home}</Box>.
          {' '}{effective.live_instances ?? 0} of {effective.max_instances} instance(s) live
          {effective.scope === 'site' ? ' across all projects using it' : ''}.
        </Typography>
        <Typography sx={{ fontSize: 12, color: neon.text, mb: 1.5 }}>
          Ghosts will launch in{' '}
          <Box component="span" sx={{ ...mono, color: neon.cyan }}>{region || '?'}</Box>
          {' '}and dial{' '}
          <Box component="span" sx={{ ...mono,
            color: effective.server_url_problem ? neon.yellow : neon.cyan }}>
            {effective.effective_server_url ?? '?'}</Box>
          {' · '}TLS verification{' '}
          <Box component="span" sx={{ color: effective.ghost_insecure ? neon.yellow : neon.green }}>
            {effective.ghost_insecure ? 'off' : 'on'}</Box>
        </Typography>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}
          sx={{ alignItems: 'flex-start' }}>
          <TextField select size="small" label="Region" value={region}
            sx={{ minWidth: 280, flex: 1 }}
            disabled={provision.isPending || regions.isLoading || !choices.length}
            onChange={(e) => {
              // Unavailable entries are shown (with why) but not taken.
              const c = choices.find((x) => x.region === e.target.value)
              if (c?.available) setRegion(c.region)
            }}
            slotProps={{
              select: { renderValue: (v) => {
                const c = choices.find((x) => x.region === v)
                return `${String(v)}${v === home ? ' (default)' : ''}`
                  + (c ? ` — ${c.label}` : '')
              } },
              input: regions.isLoading ? { endAdornment: (
                <CircularProgress size={14} sx={{ mr: 3, color: neon.cyan }} />) } : undefined,
            }}
            helperText={regions.isLoading ? `Reading regions and ${form.ipNoun}s…`
              : regions.data?.note ?? ' '}>
            {/* While loading, the default is the only entry, so the box can
                show it rather than a value MUI cannot find. */}
            {(choices.length ? choices : [{ region: home, available: true,
              label: '', reason: null, free: null, assumed: false }]).map((c) => (
              <MenuItem key={c.region} value={c.region}
                aria-disabled={!c.available}
                sx={c.available ? { fontSize: 12.5 }
                  : { fontSize: 12.5, opacity: 0.5, cursor: 'not-allowed' }}>
                <Tooltip title={c.reason ?? ''} placement="right">
                  <Box sx={{ display: 'flex', width: '100%', gap: 1.5 }}>
                    <Box component="span" sx={mono}>{c.region}</Box>
                    {c.region === home && (
                      <Box component="span" sx={{ color: neon.muted }}>default</Box>)}
                    <Box component="span" sx={{ ml: 'auto', color: c.available
                      ? neon.green : neon.yellow }}>{c.label}</Box>
                  </Box>
                </Tooltip>
              </MenuItem>
            ))}
          </TextField>
          <TextField size="small" type="number" label="How many" value={count}
            onChange={(e) => setCount(e.target.value)} sx={{ width: 150 }}
            slotProps={{ htmlInput: { min: 1, max: Math.max(1, Math.min(50, free ?? 50)) } }}
            error={!regions.isLoading && !!chosen && !countOk}
            helperText={countHelper(region, chosen, regions.isLoading, form.ipNoun)}
            disabled={provision.isPending || !chosen?.available} />
        </Stack>
        {regions.error ? <Alert severity="error" sx={{ mt: 1, fontSize: 12 }}>
          Could not read the account's regions: {String(regions.error)}</Alert> : null}
        {chosen && !chosen.available && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>
            Nothing can be launched in {region}: {chosen.reason}</Alert>
        )}
        {chosen?.available && free !== null && n > free && Number.isInteger(n) && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>
            Only {free} {form.ipNoun}{free === 1 ? '' : 's'} available in {region}: each
            ghost gets one, so request fewer or raise the quota.
            {chosen.assumed ? ' (The quota could not be read; a default is assumed.)' : ''}
          </Alert>
        )}
        {away && (
          <Alert severity="info" sx={{ mt: 1, fontSize: 12 }}>
            {region} is not the account's default region ({home}). Ghosts there
            launch on the default network and image, without the account's
            image, subnet, firewall or key overrides.
          </Alert>
        )}
        {effective.server_url_problem && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>
            {effective.server_url_problem}</Alert>
        )}
        {!effective.usable && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>
            The {effective.scope} account has no usable secret key. An admin
            must re-enter it in {effective.scope === 'site'
              ? 'Site Config → cloud account' : "this project's settings → cloud account"}.
          </Alert>
        )}
        {provision.isPending && (
          <Typography sx={{ fontSize: 11, color: neon.muted, mt: 1 }}>
            Launching instances and waiting for addresses — this can take a minute.
          </Typography>
        )}
        {provision.error ? <Alert severity="error" sx={{ mt: 1.5, fontSize: 12 }}>
          {String(provision.error)}</Alert> : null}
        {provision.data?.warning && (
          <Alert severity="warning" sx={{ mt: 1.5, fontSize: 12 }}>
            {provision.data.warning}</Alert>
        )}
        {provision.data && <Box sx={{ mt: 1.5 }}><ProvisionResult r={provision.data} /></Box>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} sx={{ color: neon.muted }}>
          {provision.data ? 'Done' : 'Cancel'}
        </Button>
        <Button disabled={!canProvision || !countOk || provision.isPending}
          onClick={() => provision.mutate(n)} sx={{ color: neon.green }}>
          {provision.isPending ? 'Launching…'
            : `Launch ${countOk ? n : ''} ghost${n === 1 ? '' : 's'}`
              + (region ? ` in ${region}` : '')}
        </Button>
      </DialogActions>
    </>
  )
}
