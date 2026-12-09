import { useEffect, useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle,
  Divider, FormControlLabel, Stack, TextField, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type CloudAccessTest, type CloudAccount, type CloudAccountIn,
  type CloudEipHeadroom, type CloudProvisionResult,
} from '../lib/api'
import { neon } from '../theme'

/**
 * The engagement's AWS account, for ghosts Oddjob launches itself.
 *
 * Shared by the Ghosts page (edit an existing account, provision) and the
 * New Engagement dialog (set one up with the project). The secret access
 * key is write-only: the server says only whether one is on file, so the
 * field is never prefilled and an empty box means "keep what is there".
 */

/** The form's own state. Strings throughout, because a number box being
 *  edited is a string until it is sent. */
export interface CloudDraft {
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
  max_instances: string
  rotate_minutes: string
}

/** The server's defaults, so a blank form submits what a fresh account
 *  would have anyway. */
export const blankCloudDraft = (): CloudDraft => ({
  access_key_id: '', secret_key: '', region: 'us-east-1',
  instance_type: 't3.small', ami_id: '', subnet_id: '',
  security_group_id: '', key_name: '', ghost_image: 'cr0n1cx/ghost:develop',
  server_url: '', ghost_insecure: false, max_instances: '10', rotate_minutes: '10',
})

export const draftFromAccount = (a: CloudAccount): CloudDraft => ({
  access_key_id: a.access_key_id ?? '',
  secret_key: '',          // write-only; never comes back
  region: a.region, instance_type: a.instance_type,
  ami_id: a.ami_id ?? '', subnet_id: a.subnet_id ?? '',
  security_group_id: a.security_group_id ?? '', key_name: a.key_name ?? '',
  ghost_image: a.ghost_image, server_url: a.server_url ?? '',
  ghost_insecure: a.ghost_insecure,
  max_instances: String(a.max_instances),
  rotate_minutes: String(a.rotate_minutes),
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
  return null
}

/** The PUT body. Blank optional fields go as null so clearing a box
 *  clears the setting; a blank secret is omitted so it keeps the one on
 *  file rather than wiping it. */
export function draftToBody(d: CloudDraft): CloudAccountIn {
  const opt = (s: string) => s.trim() || null
  return {
    access_key_id: opt(d.access_key_id),
    ...(d.secret_key.trim() ? { secret_key: d.secret_key.trim() } : {}),
    region: d.region.trim() || 'us-east-1',
    instance_type: d.instance_type.trim() || 't3.small',
    ami_id: opt(d.ami_id),
    subnet_id: opt(d.subnet_id),
    security_group_id: opt(d.security_group_id),
    key_name: opt(d.key_name),
    ghost_image: d.ghost_image.trim() || 'cr0n1cx/ghost:develop',
    server_url: opt(d.server_url),
    ghost_insecure: d.ghost_insecure,
    max_instances: Number(d.max_instances),
    rotate_minutes: Number(d.rotate_minutes),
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
  const f = (k: Exclude<keyof CloudDraft, 'ghost_insecure'>) => ({
    value: value[k],
    disabled,
    size: 'small' as const,
    fullWidth: true,
    onChange: (e: React.ChangeEvent<HTMLInputElement>) =>
      onChange({ ...value, [k]: e.target.value }),
  })
  const rot = Number(value.rotate_minutes)
  return (
    <Stack spacing={1.5}>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        <TextField label="Access key ID" placeholder="AKIA…"
          autoComplete="off" {...f('access_key_id')} />
        <TextField label="Secret access key" type="password"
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
        <TextField label="Max instances" type="number" {...f('max_instances')}
          helperText="Ceiling on live instances, 1–100." />
        <TextField label="Rotate IP every (minutes)" type="number"
          {...f('rotate_minutes')}
          helperText={rot === 0 ? '0 = off. A block still cycles on demand.'
                                : '0 = off. Max 1440.'} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        <TextField label="AMI ID (optional)" placeholder="latest, resolved at launch"
          {...f('ami_id')} />
        <TextField label="Subnet ID (optional)" placeholder="default VPC"
          {...f('subnet_id')} />
        <TextField label="Security group ID (optional)" {...f('security_group_id')} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
        <TextField label="Key pair name (optional)"
          helperText="Break-glass SSH. A ghost needs no inbound access."
          {...f('key_name')} />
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
    </Stack>
  )
}

/** The least the key needs. Kept beside the README's copy; the server
 *  calls nothing outside it (Service Quotas is optional, for the access
 *  test's quota line). */
export const CLOUD_IAM_POLICY = `{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Resource": "*", "Action": [
        "ec2:RunInstances", "ec2:DescribeInstances", "ec2:DescribeImages",
        "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups",
        "ec2:DescribeAddresses", "ec2:AllocateAddress",
        "ec2:AssociateAddress", "ec2:DisassociateAddress",
        "ec2:ReleaseAddress"] },
    { "Effect": "Allow", "Resource": "*", "Action": "ec2:CreateTags",
      "Condition": { "StringEquals": {
        "ec2:CreateAction": ["RunInstances", "AllocateAddress"] } } },
    { "Effect": "Allow", "Resource": "*", "Action": "ec2:TerminateInstances",
      "Condition": { "StringEquals": { "ec2:ResourceTag/oddjob": "ghost" } } },
    { "Effect": "Allow", "Action": "ssm:GetParameter",
      "Resource": "arn:aws:ssm:*::parameter/aws/service/ami-amazon-linux-latest/*" }
  ]
}`

function AccessResult({ r }: { r: CloudAccessTest }) {
  return (
    <Alert severity={r.ok ? 'success' : 'error'} sx={{ mt: 1.5, fontSize: 12 }}>
      {r.ok ? (
        <>
          <Box>Key works — account {r.account} ({r.region})</Box>
          <Box sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 11.5 }}>{r.arn}</Box>
          <Box sx={{ color: neon.muted }}>
            {r.eip_quota !== undefined
              ? `Elastic IPs: ${r.eip_in_use ?? '?'} of ${r.eip_quota} in use, room for ${r.eip_room}.`
              : r.eip_note}
          </Box>
        </>
      ) : (
        <>
          <Box>AWS refused the key{r.error_code ? ` (${r.error_code})` : ''}.</Box>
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

/** What provisioning `n` more ghosts does to the region's Elastic IPs.
 *  Rotation allocates the new address before releasing the old, which
 *  needs one free slot; with none it releases first (a brief IP gap). A
 *  ghost launched with no slot at all keeps its auto-assigned public IP. */
export function headroomWarning(h: CloudEipHeadroom, n: number): string | null {
  if (h.free === null) return null
  const k = h.free
  if (n < k) return null
  const assumed = h.quota_source === 'assumed'
    ? ` (quota assumed: the AWS default of ${h.quota}; it could not be read)` : ''
  let msg = `${n} ghost${n === 1 ? '' : 's'} with ${k} free Elastic IP${k === 1 ? '' : 's'}`
    + `${assumed}: rotation will release-then-allocate (brief IP gap).`
  if (n > k) {
    msg += ` ${n - k} will get no Elastic IP: they keep the instance's`
      + ' auto-assigned public IP, are flagged, and rotation retries the allocation.'
  }
  return msg
}

function ProvisionResult({ r }: { r: CloudProvisionResult }) {
  return (
    <Alert severity={r.failed ? (r.launched ? 'warning' : 'error') : 'success'}
      sx={{ fontSize: 12 }}>
      <Box sx={{ mb: r.agents.length ? 0.6 : 0 }}>
        Launched {r.launched}{r.failed ? `, ${r.failed} failed` : ''}, dialing{' '}
        <Box component="span" sx={{ fontFamily: 'ui-monospace, monospace' }}>
          {r.server_url}</Box>
        {r.ghost_insecure ? ' with TLS verification off' : ''}.
        {r.no_eip ? ` ${r.no_eip} without an Elastic IP (quota full).` : ''}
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

/** The Ghosts page's dialog: edit, remove, provision. Admin only — the
 *  caller does not render it for anyone else, and the server refuses. */
export function CloudAccountDialog({ project, onClose }: {
  project: string; onClose: () => void
}) {
  const qc = useQueryClient()
  const key = ['ghost-cloud', project]
  const { data: acct, isLoading, error } = useQuery({
    queryKey: key,
    queryFn: () => api.cloudAccount(project),
  })
  const [draft, setDraft] = useState<CloudDraft | null>(null)
  const [confirmRemove, setConfirmRemove] = useState(false)
  const [count, setCount] = useState('1')
  const [showPolicy, setShowPolicy] = useState(false)

  // Seed the form once the account (or its absence) is known. Only
  // once: an SSE refetch mid-edit must not overwrite what is being typed.
  useEffect(() => {
    if (isLoading || draft) return
    setDraft(acct ? draftFromAccount(acct) : blankCloudDraft())
  }, [acct, isLoading, draft])

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key })
    void qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
  }
  const save = useMutation({
    mutationFn: (d: CloudDraft) => api.setCloudAccount(project, draftToBody(d)),
    onSuccess: (a) => {
      qc.setQueryData(key, a)
      setDraft(draftFromAccount(a))
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: () => api.deleteCloudAccount(project),
    onSuccess: () => {
      qc.setQueryData(key, null)
      setDraft(blankCloudDraft())
      setConfirmRemove(false)
      refresh()
    },
  })
  // Test what is in the form: typed values win, blanks fall back to what
  // the server has stored (the secret above all, which it never sends).
  const test = useMutation({
    mutationFn: (d: CloudDraft) => api.testCloudAccess(project, {
      ...(d.access_key_id.trim() ? { access_key_id: d.access_key_id.trim() } : {}),
      ...(d.secret_key.trim() ? { secret_key: d.secret_key.trim() } : {}),
      ...(d.region.trim() ? { region: d.region.trim() } : {}),
    }),
  })
  const provision = useMutation({
    mutationFn: (n: number) => api.provisionCloud(project, n),
    onSettled: () => {
      refresh()
      void qc.invalidateQueries({ queryKey: ['ghost-cloud-eip', project] })
    },
  })
  // Elastic IP room, read from AWS: only once there is a key to read with,
  // and not refetched on every fleet event (it is a provider call).
  const headroom = useQuery({
    queryKey: ['ghost-cloud-eip', project],
    queryFn: () => api.cloudEipHeadroom(project),
    enabled: !!acct && acct.secret_set && !!acct.access_key_id,
    staleTime: 60_000,
    retry: false,
  })

  const problem = draft ? draftProblem(draft) : null
  const n = Number(count)
  const countOk = Number.isInteger(n) && n >= 1 && n <= 50
  const canProvision = !!acct && acct.secret_set && !!acct.access_key_id
    && !acct.server_url_problem
  const eipWarn = headroom.data && countOk ? headroomWarning(headroom.data, n) : null
  // Provisioning uses what is SAVED; say so when the form says otherwise.
  const unsavedTarget = !!acct && !!draft && (
    draft.server_url.trim() !== (acct.server_url ?? '')
    || draft.ghost_insecure !== acct.ghost_insecure)

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>AWS account for {project}</DialogTitle>
      <DialogContent>
        <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1.5 }}>
          Ghosts launched here run on this account and bill to it. The
          secret key is sealed on the server and never shown again. The key
          needs EC2 instance and Elastic IP actions, nothing more{' '}
          <Box component="span" onClick={() => setShowPolicy(!showPolicy)}
            sx={{ color: neon.cyan, cursor: 'pointer', textDecoration: 'underline' }}>
            {showPolicy ? '(hide IAM policy)' : '(show IAM policy)'}
          </Box>.
        </Typography>
        {showPolicy && (
          <Box component="pre" sx={{ fontSize: 11, color: neon.text, mb: 1.5, p: 1,
            overflowX: 'auto', border: `1px solid ${alpha(neon.cyan, 0.2)}` }}>
            {CLOUD_IAM_POLICY}
          </Box>
        )}
        {error ? <Alert severity="error" sx={{ mb: 1.5 }}>{String(error)}</Alert> : null}
        {acct && (
          <Typography sx={{ fontSize: 12, color: neon.text, mb: 1.5 }}>
            {acct.live_instances} live instance(s) of at most {acct.max_instances}
            {' · '}secret{' '}
            <Box component="span" sx={{ color: acct.secret_set ? neon.green : neon.yellow }}>
              {acct.secret_set ? 'set' : 'not set'}
            </Box>
            {' · '}IP rotation{' '}
            {acct.rotate_minutes ? `every ${acct.rotate_minutes} min` : 'off'}
          </Typography>
        )}
        {draft && (
          <CloudAccountFields value={draft} onChange={setDraft}
            secretSet={acct ? acct.secret_set : undefined}
            disabled={save.isPending} />
        )}
        {problem && draft && <Alert severity="warning" sx={{ mt: 1.5, fontSize: 12 }}>{problem}</Alert>}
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

        <Divider sx={{ my: 2, borderColor: alpha(neon.cyan, 0.15) }} />
        <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
                          letterSpacing: '0.12em', textTransform: 'uppercase',
                          color: neon.cyan, mb: 1 }}>
          Provision ghosts
        </Typography>
        <Stack direction="row" spacing={1.5} sx={{ alignItems: 'flex-start' }}>
          <TextField size="small" type="number" label="How many" value={count}
            onChange={(e) => setCount(e.target.value)} sx={{ width: 130 }}
            error={!countOk} helperText={countOk ? '1–50' : 'Between 1 and 50'}
            disabled={provision.isPending} />
          <Button variant="outlined" size="small"
            disabled={!canProvision || !countOk || provision.isPending}
            onClick={() => provision.mutate(n)}
            sx={{ mt: 0.4, color: neon.green, borderColor: alpha(neon.green, 0.5) }}>
            {provision.isPending ? 'Launching…' : `Provision ${countOk ? n : ''} ghost${n === 1 ? '' : 's'}`}
          </Button>
        </Stack>
        {acct?.effective_server_url && (
          <Typography sx={{ fontSize: 11.5, color: neon.text, mt: 0.5 }}>
            Ghosts will dial{' '}
            <Box component="span" sx={{ fontFamily: 'ui-monospace, monospace',
              color: acct.server_url_problem ? neon.yellow : neon.cyan }}>
              {acct.effective_server_url}</Box>
            {acct.server_url ? '' : ' (Server URL not set; this address)'}
            {' · '}TLS verification{' '}
            <Box component="span" sx={{ color: acct.ghost_insecure ? neon.yellow : neon.green }}>
              {acct.ghost_insecure ? 'off' : 'on'}</Box>
            {unsavedTarget ? ' — unsaved changes above are not used until saved' : ''}
          </Typography>
        )}
        {headroom.data && (
          <Typography sx={{ fontSize: 11.5, color: neon.muted, mt: 0.5 }}>
            Elastic IPs in {headroom.data.region}:{' '}
            {headroom.data.in_use === null
              ? `could not be counted${headroom.data.note ? ` (${headroom.data.note})` : ''}`
              : `${headroom.data.in_use} of ${headroom.data.quota} in use, ${headroom.data.free} free`
                + (headroom.data.quota_source === 'assumed'
                  ? ' (quota assumed: AWS default)' : '')}
          </Typography>
        )}
        {eipWarn && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>{eipWarn}</Alert>
        )}
        {acct?.server_url_problem && (
          <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}>{acct.server_url_problem}</Alert>
        )}
        {!canProvision && !isLoading && !acct?.server_url_problem && (
          <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
            {acct ? 'Set an access key and secret, then save, to provision.'
                  : 'Save an account first.'}
          </Typography>
        )}
        {provision.isPending && (
          <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
            Launching instances and waiting for addresses — this can take a minute.
          </Typography>
        )}
        {provision.error ? <Alert severity="error" sx={{ mt: 1.5, fontSize: 12 }}>
          {String(provision.error)}</Alert> : null}
        {provision.data && <Box sx={{ mt: 1.5 }}><ProvisionResult r={provision.data} /></Box>}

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
            Forget these credentials?
            {acct.live_instances > 0
              ? ` ${acct.live_instances} instance(s) keep running and billing, and Oddjob `
                + 'can no longer cycle or terminate them. Terminate them first.'
              : ' Nothing is running on it.'}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        {acct && (
          <Button onClick={() => setConfirmRemove(true)} disabled={remove.isPending}
            sx={{ color: neon.red, mr: 'auto' }}>
            Remove account
          </Button>
        )}
        <Button onClick={onClose} sx={{ color: neon.muted }}>Close</Button>
        <Button disabled={!draft || test.isPending}
          onClick={() => draft && test.mutate(draft)}
          sx={{ color: neon.cyan }}>
          {test.isPending ? 'Testing…' : 'Test access'}
        </Button>
        <Button disabled={!draft || !!problem || save.isPending}
          onClick={() => draft && save.mutate(draft)}
          sx={{ color: neon.green }}>
          {save.isPending ? 'Saving…' : 'Save'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
