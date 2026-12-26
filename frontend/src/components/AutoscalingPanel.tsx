import { useEffect, useMemo, useState } from 'react'
import {
  Box, Button, Chip, FormControlLabel, MenuItem, Stack, Switch, TextField,
  Tooltip, Typography, alpha,
} from '@mui/material'
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type CloudEffective, type CloudProvider } from '../lib/api'
import { providerName } from '../lib/cloudProviders'
import { useAuth } from '../lib/auth'
import { effectiveKey } from './CloudAccountPanel'
import { neon } from '../theme'

/** The sentinel the regions multiselect uses for "every enabled region".
 *  Stored as an EMPTY list; this value only ever appears in the picker. */
const ALL = '__all__'

/** Autoscaling on the Ghosts page below Routing, one cloud at a time: a
 *  project with accounts in several picks which it is setting. */
export function AutoscalingPanel({ project, effective }:
  { project: string; effective: CloudEffective | undefined }) {
  const first = effective?.provider ?? undefined
  const [picked, setPicked] = useState<CloudProvider>()
  const other = picked && picked !== first ? picked : undefined
  const { data } = useQuery({
    queryKey: effectiveKey(project, other),
    queryFn: () => api.cloudEffective(project, other),
    enabled: !!other,
  })
  const provider = other ?? first
  const list = effective?.providers ?? []
  return (
    <ProviderAutoscaling key={provider ?? 'none'} project={project}
      effective={other ? data : effective} provider={provider}
      picker={list.length > 1 && (
        <TextField select size="small" label="Cloud" value={provider ?? ''}
          sx={{ width: 170 }}
          onChange={(e) => setPicked(e.target.value as CloudProvider)}>
          {list.map((p) => <MenuItem key={p.provider} value={p.provider}>{p.name}</MenuItem>)}
        </TextField>
      )} />
  )
}

/** Autoscaling for one provider's effective account.
 *
 *  Greyed out when the project has no cloud account anywhere
 *  (`effective.configured === false`) -- an SSM- or hand-deployed fleet has
 *  nothing to autoscale. When the project only inherits the SITE account,
 *  enabling here clones it into a project override server-side, so the
 *  operator never has to re-enter a credential they cannot see.
 *
 *  The Max ceiling is not a number the operator invents: it is the live
 *  total of FREE addresses (Elastic/reserved/public IPs) across the selected regions, because a ghost
 *  cannot launch without one. That headroom IS the max, and the field is
 *  held to it.
 */
function ProviderAutoscaling({ project, effective, provider, picker }: {
  project: string; effective: CloudEffective | undefined
  provider: CloudProvider | undefined; picker: React.ReactNode
}) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const admin = canWrite(project)
  const configured = !!effective?.configured

  const [enabled, setEnabled] = useState(false)
  const [min, setMin] = useState('1')
  const [max, setMax] = useState('10')
  // Empty list = All Regions. The picker shows that as its first option.
  const [regions, setRegions] = useState<string[]>([])
  const [instanceType, setInstanceType] = useState('')
  const [dirty, setDirty] = useState(false)

  // Seed the form from the server's view whenever it changes (and after a
  // save, which returns the fresh effective). Resets the dirty flag so the
  // Save button reflects only the operator's own edits.
  useEffect(() => {
    if (!effective) return
    setEnabled(effective.autoscale_enabled)
    setMin(String(effective.autoscale_min ?? 1))
    setMax(effective.autoscale_max == null ? '10' : String(effective.autoscale_max))
    setRegions(effective.autoscale_regions ?? [])
    setInstanceType(effective.instance_type ?? '')
    setDirty(false)
  }, [effective])

  // Per-region Elastic-IP headroom: admin-only, and only worth reading once
  // there is an account to read it from. The free IPs are the true ceiling.
  const { data: regionsData } = useQuery({
    queryKey: ['ghost-cloud-regions', project, provider],
    queryFn: () => api.cloudRegions(project, provider),
    enabled: admin && configured,
    staleTime: 60_000,
  })

  // Recommended sizes that every selected region can actually launch.
  // Refetches when the region selection changes (the key carries it).
  const { data: typesData } = useQuery({
    queryKey: ['ghost-cloud-instance-types', project, provider, regions.join(',')],
    queryFn: () => api.cloudInstanceTypes(project, regions, provider),
    enabled: admin && configured && enabled,
    staleTime: 60_000,
  })

  // The Max ceiling: free Elastic IPs summed across the selected regions,
  // or across all of them when "All Regions" is chosen.
  const { headroom, headroomRegions } = useMemo(() => {
    const rows = regionsData?.regions ?? []
    const picked = regions.length
      ? rows.filter((r) => regions.includes(r.region)) : rows
    // DigitalOcean's limits are account-wide: every region reports the same
    // room, so it is counted once.
    const free = provider === 'digitalocean'
      ? Math.max(0, ...picked.map((r) => r.free ?? 0))
      : picked.reduce((s, r) => s + (r.free ?? 0), 0)
    return { headroom: rows.length ? free : null, headroomRegions: picked.length }
  }, [regionsData, regions, provider])

  const mn = Number(min)
  const mx = Number(max)
  const minErr = min.trim() === '' || !(Number.isInteger(mn) && mn >= 1 && mn <= 100)
    ? 'Whole number 1–100.' : ''
  let maxErr = ''
  // 2-100: the server's bound, which is the account's instance cap's bound
  // too, since a Max above the cap lifts it (see cloud.py set_autoscale).
  if (max.trim() === '' || !(Number.isInteger(mx) && mx >= 2 && mx <= 100)) {
    maxErr = 'Whole number 2–100.'
  } else if (!minErr && mx <= mn) {
    maxErr = 'Must be greater than the minimum.'
  } else if (headroom != null && mx > headroom) {
    maxErr = `Only ${headroom} free address(es) across the selected region(s).`
  }
  const valid = !minErr && !maxErr && !!instanceType.trim()

  const save = useMutation({
    mutationFn: () => api.setAutoscale(project, {
      enabled, min: mn, max: mx, regions, instance_type: instanceType,
    }, provider),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: effectiveKey(project) })
      qc.invalidateQueries({ queryKey: ['ghost-cloud-regions', project] })
      setDirty(false)
    },
  })

  const regionNames = (regionsData?.regions ?? []).map((r) => r.region)
  const types = typesData?.types ?? []
  const touch = () => setDirty(true)

  // MUI multiple-select toggles a value in/out of the array. Translate that
  // into our "empty = all" model: picking All Regions clears the list;
  // picking a real region drops All Regions; clearing the last one is All.
  const onRegions = (next: string[]) => {
    const hadAll = regions.length === 0
    const picked = next.includes(ALL) && !hadAll ? [] : next.filter((x) => x !== ALL)
    setRegions(picked)
    touch()
  }

  const canEdit = admin && configured
  const headroomNote = headroom == null ? ''
    : `Up to ${headroom} available across ${headroomRegions} region(s).`

  return (
    <Box sx={{
      border: `1px solid ${alpha(configured ? neon.cyan : neon.muted, 0.25)}`,
      borderRadius: 1, p: 1.5, mb: 1.5,
      opacity: configured ? 1 : 0.6,
    }}>
      <Stack direction="row" spacing={1.5} useFlexGap
        sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Tooltip title={configured
          ? `Grow and shrink this engagement’s ${providerName(provider)} fleet to fit `
            + 'the queued work.'
          : 'No cloud account is configured, so there is no fleet to autoscale.'}>
          <FormControlLabel
            sx={{ m: 0 }}
            control={<Switch size="small" checked={enabled} disabled={!canEdit}
              onChange={(e) => { setEnabled(e.target.checked); touch() }} />}
            label={<Typography sx={{ fontSize: 13, fontWeight: 600 }}>
              Autoscaling
            </Typography>} />
        </Tooltip>
        {picker}
        <Chip size="small" label={enabled ? 'Enabled' : 'Disabled'}
          sx={{ height: 21, fontSize: 11,
            color: enabled ? neon.green : neon.muted,
            borderColor: alpha(enabled ? neon.green : neon.muted, 0.5) }}
          variant="outlined" />
        {!configured && (
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            Configure a cloud account to enable autoscaling.
          </Typography>
        )}
        {effective?.scope === 'site' && configured && (
          <Tooltip title="This engagement inherits the site-wide cloud account. Enabling autoscaling here creates a project override and edits that — the site account is left alone.">
            <Chip size="small" label="inherits site account" variant="outlined"
              sx={{ height: 21, fontSize: 11, color: neon.muted,
                borderColor: alpha(neon.muted, 0.5) }} />
          </Tooltip>
        )}

        {configured && enabled && (
          <>
            {effective?.server_url_problem && (
              // Autoscaling is on but the unattended floor has no server to
              // dial, so the fleet stays empty with nothing on screen to say
              // why. Name the missing half rather than look idle.
              <Typography sx={{ width: '100%', fontSize: 11, color: neon.red }}>
                Autoscaling is on, but Ghosts cannot launch unattended until a
                Server URL is set on the account: {effective.server_url_problem}
              </Typography>
            )}
            <TextField label="Min" type="number" size="small" value={min}
              disabled={!canEdit}
              onChange={(e) => { setMin(e.target.value); touch() }}
              error={!!minErr} helperText={minErr || undefined}
              sx={{ width: 110 }} />
            <TextField label="Max" type="number" size="small" value={max}
              disabled={!canEdit}
              onChange={(e) => { setMax(e.target.value); touch() }}
              error={!!maxErr}
              helperText={maxErr || 'At least 2, above Min.'}
              // The headroom ("Up to X available across Y region(s)") used to
              // sit inline; it is background, not an instruction, so it moves
              // to a hover balloon on an info icon and only when there is one.
              slotProps={{ input: { endAdornment: headroomNote
                ? <Tooltip title={headroomNote}>
                    <InfoOutlinedIcon sx={{ fontSize: 16, color: neon.muted,
                      cursor: 'help' }} />
                  </Tooltip>
                : undefined } }}
              sx={{ width: 240 }} />
            <TextField select label="Regions" size="small"
              disabled={!canEdit}
              value={regions.length ? regions : [ALL]}
              onChange={(e) => onRegions(e.target.value as unknown as string[])}
              slotProps={{ select: {
                multiple: true,
                renderValue: (v: unknown) => {
                  const arr = v as string[]
                  return (arr.length === 0 || arr.includes(ALL))
                    ? 'All Regions' : arr.join(', ')
                },
              } }}
              sx={{ width: 220 }}>
              <MenuItem value={ALL}>All Regions</MenuItem>
              {regionNames.map((r) => (
                <MenuItem key={r} value={r}>{r}</MenuItem>
              ))}
            </TextField>
            <TextField select label="Instance size" size="small"
              disabled={!canEdit}
              value={instanceType}
              onChange={(e) => { setInstanceType(e.target.value); touch() }}
              helperText="Recommended sizes every selected region offers."
              // The recommender's note (e.g. "instance types could not be read
              // for ...") used to replace the inline helper text; it is an
              // aside, so it moves to a hover balloon on an info icon, shown
              // only when there is a note. The adornment renders before the
              // select arrow, which is fine -- it is kept small.
              slotProps={{ input: { endAdornment: typesData?.note
                ? <Tooltip title={typesData.note}>
                    <InfoOutlinedIcon sx={{ fontSize: 16, color: neon.muted,
                      cursor: 'help' }} />
                  </Tooltip>
                : undefined } }}
              sx={{ minWidth: 260 }}>
              {/* Keep the stored type selectable even if the recommender
                  no longer lists it, so a save does not silently change it. */}
              {instanceType && !types.some((t) => t.instance_type === instanceType) && (
                <MenuItem value={instanceType}>{instanceType}</MenuItem>
              )}
              {types.map((t) => (
                <MenuItem key={t.instance_type} value={t.instance_type}>
                  <Tooltip title={t.fit} placement="right" enterDelay={200}>
                    <Box sx={{ width: '100%' }}>
                      {t.instance_type} · {t.vcpu} vCPU / {t.mem_gib} GiB
                    </Box>
                  </Tooltip>
                </MenuItem>
              ))}
            </TextField>
          </>
        )}

        {canEdit && (
          <Button size="small" variant="outlined"
            disabled={!dirty || (enabled && !valid) || save.isPending}
            onClick={() => save.mutate()}>
            {save.isPending ? 'Saving…' : 'Save'}
          </Button>
        )}
      </Stack>
      {save.isError && (
        <Typography sx={{ fontSize: 11, color: neon.red, mt: 0.5 }}>
          {(save.error as Error)?.message || 'Could not save autoscaling.'}
        </Typography>
      )}
    </Box>
  )
}
