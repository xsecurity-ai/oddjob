import { useMemo, useState, type FormEvent } from 'react'
import {
  Alert, Autocomplete, Box, Button, Checkbox, Chip, Collapse, Dialog, DialogActions,
  DialogContent, DialogTitle, Divider, FormControlLabel, IconButton, MenuItem,
  Select, Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { neon, glow } from '../theme'
import { sortedStrings } from '../lib/sortOptions'
import { PillInput } from './PillInput'
import { makeScopePills } from './scopePills'
import {
  CloudAccountFields, blankCloudDraft, draftProblem, draftToBody, type CloudDraft,
} from './CloudAccountPanel'
import { PROVIDERS, PROVIDER_FORMS } from '../lib/cloudProviders'
import type { CloudProvider } from '../lib/api'

/**
 * New engagement. Any signed-in user may create one and becomes its admin.
 *
 * Scope is a single textarea rather than four typed fields: a scope document
 * arrives as a pasted block mixing ranges, addresses and names, and asking
 * someone to classify 400 lines by hand is how a /24 gets filed as a
 * hostname. The server derives the kind and names back anything it could not
 * parse, so a couple of bad lines never cost you the other 398.
 */
const ROLES = [
  { value: 'admin', label: 'Project admin' },
  { value: 'user', label: 'User' },
  // Stored as `readonly`; "Viewer" is just the friendlier name for it.
  { value: 'readonly', label: 'Viewer' },
]

type Delivery = 'site' | 'override' | 'both'
type Privacy = 'default' | 'private' | 'public'

const DELIVERY: { value: Delivery; label: string }[] = [
  { value: 'site', label: 'The site workspace' },
  { value: 'override', label: 'The customer workspace only' },
  { value: 'both', label: 'Both workspaces' },
]
const DELIVERY_HELP: Record<Delivery, string> = {
  site: 'The override token is stored but unused until you switch this.',
  override: 'Nothing is posted to the site workspace for this engagement.',
  both: 'Visible to the customer and kept on the internal record.',
}

/** Mirrors backend/app/slack.py — Slack rejects anything else. */
function normaliseChannel(raw: string): string {
  return raw.trim().replace(/^#/, '').toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-').replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '').slice(0, 80);
}

/** Mirrors `derive_code` in backend/app/routers/projects.py.
 *
 *  A preview only — the server derives the real one and makes it
 *  unique, so a drift between these two shows up as a suffix and never
 *  as a wrong code. Accents are folded rather than stripped, so Über
 *  previews as UBER and not BER. */
function deriveCode(name: string): string {
  return name.normalize('NFKD').replace(/\p{Diacritic}/gu, '')
    .trim().toUpperCase().replace(/ /g, '-')
    .replace(/[^A-Z0-9-]+/g, '-').replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '').slice(0, 56) || 'ENGAGEMENT';
}

type Contact = { name: string; email: string; phone: string; title: string; primary_contact: boolean }
type Member = { username: string; role: string }

const blankContact = (): Contact =>
  ({ name: '', email: '', phone: '', title: '', primary_contact: false })

export function NewProjectDialog({ onClose, onCreated }: {
  onClose: () => void
  onCreated: (code: string) => void
}) {
  const qc = useQueryClient()
  const [customer, setCustomer] = useState('')
  // The engagement's name. There is no separate code field: the code
  // is the join key, it is this name in a form a URL and a directory
  // can hold, and the server derives it. Asking for both meant typing
  // the same word twice and getting ACME/ACME in every list.
  const [opname, setOpname] = useState('')
  //: What the server assigned, so the "Open it" action below opens the
  //: project that was actually created rather than a guess at its code.
  const [createdCode, setCreatedCode] = useState('')
  const [scope, setScope] = useState('')
  // Asked here and not only on the config screen: the apex-versus-
  // wildcard rule is met at paste time, and an operator who learns it
  // later learns it as a refused scan on a host they thought they had.
  const [scopeSubs, setScopeSubs] = useState(false)
  // Rebuilt only when the checkbox moves. `Analyse` has to be
  // referentially stable or the memo it feeds rebuilds on every
  // keystroke, which is the whole performance argument gone.
  const scopeAnalyse = useMemo(() => makeScopePills(scopeSubs), [scopeSubs])
  // Cloud providers whose domains go on the IN-SCOPE list — "we are
  // allowed to work in this cloud". The same control the config screen
  // has, surfaced here so it is set at create time rather than found
  // missing on the first scan.
  const [inClouds, setInClouds] = useState<string[]>([])
  // The out-of-scope box. A separate list rather than `!`-prefixed lines
  // buried in the scope paste: a barred host is a deliberate statement and
  // reads as one on its own. Its pills are forced to the exclusion form so
  // the operator sees "· out" without typing a marker; on submit each line
  // is sent `!`-prefixed, which is exactly how the scope box's `!foo` is.
  const [outScope, setOutScope] = useState('')
  const outAnalyse = useMemo(() => makeScopePills(scopeSubs, true), [scopeSubs])
  const cloudsQ = useQuery({
    queryKey: ['cloud-providers'], queryFn: () => api.cloudProviders(),
  })
  const [slackToken, setSlackToken] = useState('')
  const [slackChannel, setSlackChannel] = useState('')
  const [delivery, setDelivery] = useState<Delivery>('site')
  const [privacy, setPrivacy] = useState<Privacy>('default')
  const [contacts, setContacts] = useState<Contact[]>([blankContact()])
  const [members, setMembers] = useState<Member[]>([{ username: '', role: 'user' }])
  // Optional. Folded away by default: most engagements deploy ghosts by
  // hand, and a block of AWS fields up front reads as required.
  const [cloudOpen, setCloudOpen] = useState(false)
  const [cloud, setCloud] = useState<CloudDraft>(blankCloudDraft)
  // Only an entered access key means "set an account up" — the other
  // fields carry defaults and would otherwise always look filled in.
  const wantCloud = !!(cloud.access_key_id.trim() || cloud.secret_key.trim())
  const cloudProblem = wantCloud ? draftProblem(cloud) : null
  const [err, setErr] = useState<string | null>(null)
  const [warn, setWarn] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)

  // Only users who already administer a project may list people. A first-time
  // creator cannot, so the field stays free text and the server validates —
  // which is also why the whole directory is not handed to everyone.
  const picker = useQuery({
    queryKey: ['users-selectable'], queryFn: api.selectableUsers, retry: false,
  })
  const options = (picker.data ?? []).map((u) => u.username)

  // Only so the dialog can show what the channel will be called and whether
  // it will be private; the rest of the site config stays admin-only.
  const defaults = useQuery({ queryKey: ['settings-defaults'], queryFn: api.settingsDefaults })
  const prefix = defaults.data?.slack_channel_prefix ?? ''
  const sitePrivate = defaults.data?.slack_default_private ?? true

  const hasToken = !!slackToken.trim()
  // The channel is named after the operation when there is one, which
  // is what the existing channels are actually called.
  const channelFrom = opname.trim()
  const defaultChannel = channelFrom ? normaliseChannel(prefix + channelFrom) : ''
  const resolvedChannel = slackChannel.trim()
    ? normaliseChannel(slackChannel)
    : defaultChannel
  const channelPreview = resolvedChannel
    ? `Will be #${resolvedChannel}`
    : 'Defaults to the site prefix plus the engagement name.'

  // Selecting a delivery that needs a token and then clearing the token
  // would be refused by the server, so fall back rather than letting the
  // form hold a state it cannot submit.
  const effectiveDelivery: Delivery = hasToken ? delivery : 'site'

  const scopeLines = scope.split('\n').map((l) => l.trim()).filter(Boolean)
  // Approved cloud providers contribute their domains to the in-scope
  // list, the same as ticking them on the config screen.
  const cloudLines = (cloudsQ.data ?? [])
    .filter((c) => inClouds.includes(c.key))
    .flatMap((c) => c.domains)
  // Out-of-scope lines go in the one scope array the server classifies,
  // marked `!` so they land on the exclusion list — but never double-marked
  // if the operator typed their own `!`/`-`.
  const outLines = outScope.split('\n').map((l) => l.trim()).filter(Boolean)
    .map((l) => (l.startsWith('!') || l.startsWith('-') ? l : `!${l}`))
  const allScope = [...scopeLines, ...cloudLines, ...outLines]

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setWarn(null); setBusy(true)
    try {
      const r = await api.createProject({
        // No code: the server derives one from the name and makes it
        // unique. One name, not a name and a slug that have to agree.
        codename: opname.trim(),
        name: opname.trim() || customer.trim(),
        client: customer.trim() || null,
        scope: allScope,
        scope_include_subdomains: scopeSubs,
        contacts: contacts.filter((c) => c.name.trim()),
        members: members.filter((m) => m.username.trim()),
        slack_token: slackToken.trim() || null,
        slack_channel: slackChannel.trim() || null,
        slack_delivery: effectiveDelivery,
        slack_private: privacy === 'default' ? null : privacy === 'private',
      })
      // The project exists from here on. A cloud failure is reported
      // against it rather than as a failed create, so retrying does not
      // make a second engagement.
      const problems: string[] = []
      if (wantCloud) {
        try {
          await api.setCloudAccount(r.project.code, cloud.provider, draftToBody(cloud))
        } catch (ce) {
          problems.push('The cloud account was not saved: '
            + (ce instanceof Error ? ce.message : String(ce))
            + ' — set it from Ghosts → cloud account.')
        }
      }
      await qc.invalidateQueries()
      problems.unshift(...r.scope_errors, ...r.member_errors)
      if (problems.length) {
        // Created, but not everything landed. Say so rather than closing on
        // a half-applied result the person never sees.
        setCreatedCode(r.project.code)
        setWarn([
          `Created ${r.project.code} with ${r.scope.length} scope entries, ` +
          `${r.contacts.length} contact(s) and ${r.members.length} member(s).`,
          ...problems,
        ])
        setBusy(false)
        return
      }
      onCreated(r.project.code)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const section = (title: string, hint?: string) => (
    <Box sx={{ pt: 1 }}>
      <Typography sx={{
        fontFamily: `'Orbitron', sans-serif`, fontSize: 10, letterSpacing: '0.16em',
        textTransform: 'uppercase', color: neon.cyan, textShadow: glow(neon.cyan, 0.45),
      }}>{title}</Typography>
      {hint && <Typography sx={{ mt: 0.4, fontSize: 10.5, color: alpha(neon.muted, 0.85) }}>
        {hint}
      </Typography>}
    </Box>
  )

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth component="form" onSubmit={submit}
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.97), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.cyan, 0.45)}`,
        boxShadow: `0 0 44px ${alpha(neon.cyan, 0.22)}`,
        width: '92vw', maxWidth: 900,
      } } }}>
      <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 13,
                         letterSpacing: '0.14em', color: neon.cyan,
                         textShadow: glow(neon.cyan, 0.5),
                         borderBottom: `1px solid ${alpha(neon.cyan, 0.28)}` }}>
        NEW ENGAGEMENT
      </DialogTitle>

      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {err && <Alert severity="error" variant="outlined" sx={{ fontSize: 12.5 }}>{err}</Alert>}
          {warn && (
            <Alert severity="warning" variant="outlined" sx={{ fontSize: 12.5 }}
                   action={<Button size="small" onClick={() => onCreated(createdCode)}
                             sx={{ color: neon.cyan }}>Open it</Button>}>
              {warn.map((w, i) => <Box key={i} sx={{ mb: i === 0 ? 1 : 0.3 }}>{w}</Box>)}
            </Alert>
          )}

          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField size="small" fullWidth required label="Customer" value={customer}
              onChange={(e) => setCustomer(e.target.value)} placeholder="Acme Corp" />
            <TextField size="small" fullWidth required label="Engagement name"
              value={opname} onChange={(e) => setOpname(e.target.value)}
              placeholder="FALCON"
              helperText={opname.trim()
                ? `Names the Slack channel. Referred to as ${deriveCode(opname)}.`
                : "What this engagement is called. Names the Slack channel."} />
          </Stack>

          <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
          {section('Scope', 'One per line. CIDR, IPv4, IPv6 and FQDN are detected automatically — '
            + 'prefix a line with ! or - to record it as an exclusion. Anything unparseable is '
            + 'reported back rather than silently dropped.')}
          {/* The line count that used to sit under this box is part of
              the input's own summary now, along with the kind breakdown
              and anything the server will refuse — which is the thing a
              400-line paste actually needs said about it. The subdomains
              checkbox keeps its place beside it, and is wired into the
              pills as well as into the payload: ticking it changes what
              every fqdn line MEANS, so the chips have to say so at the
              moment it is ticked rather than after the engagement is
              created. */}
          <PillInput
            label="Scope" value={scope} onChange={setScope}
            analyse={scopeAnalyse} accent={neon.cyan} minRows={5}
            placeholder="203.0.113.0/24, 2001:db8::/32, portal.acme.example, !203.0.113.5"
            helperText={'One per line. FQDNs and single IPs in scope become targets '
              + "automatically; CIDR ranges and wildcards don't."} />
          <Stack
            direction="row"
            spacing={2}
            useFlexGap
            sx={{
              alignItems: "center",
              flexWrap: "wrap",
              mt: -1
            }}>
            <FormControlLabel
              control={<Checkbox size="small" checked={scopeSubs}
                         onChange={(e) => setScopeSubs(e.target.checked)} />}
              label="Include subdomains"
              slotProps={{ typography: { sx: { fontSize: 12 } } }} />
            <Typography sx={{ fontSize: 11, color: neon.muted }}>
              {scopeSubs
                ? 'acme.example also covers a.acme.example. Ranges and'
                  + ' wildcards are unaffected.'
                : 'Each name covers itself only.'}
            </Typography>
          </Stack>

          {/* Cloud selection (in scope). Approving a provider puts its
              domains on the in-scope list — it says "we may work in this
              cloud". It does NOT put other tenants of that cloud in scope,
              and no provider zone is ever enumerated for more. The same
              control the config screen has, set here at create time. */}
          <Stack spacing={0.8} sx={{ mt: -0.5 }}>
            <Select size="small" multiple displayEmpty
              value={inClouds}
              onChange={(e) => setInClouds(
                typeof e.target.value === 'string'
                  ? e.target.value.split(',')
                  : (e.target.value as string[]))}
              renderValue={(v) => (v as string[]).length
                ? `${(v as string[]).length} cloud(s) in scope`
                : 'Cloud providers in scope…'}
              sx={{ fontSize: 12.5 }}>
              {(cloudsQ.data ?? []).map((c) => (
                <MenuItem key={c.key} value={c.key} sx={{ fontSize: 12.5 }}>
                  <Checkbox size="small" checked={inClouds.includes(c.key)} />
                  <Box>
                    <Box sx={{ fontSize: 12.5 }}>{c.name}</Box>
                    <Box sx={{ fontSize: 10.5, color: neon.muted }}>
                      {c.domains.slice(0, 3).join(', ')}
                      {c.domains.length > 3 ? ` +${c.domains.length - 3}` : ''}
                    </Box>
                  </Box>
                </MenuItem>
              ))}
            </Select>
            <Typography sx={{ fontSize: 11, color: neon.muted }}>
              Adds each provider's domains to the in-scope list. It does not
              put other tenants of that cloud in scope.
            </Typography>
          </Stack>

          {/* Out of scope. Barred outright and always wins over the
              in-scope list; sent `!`-prefixed, exactly like typing `!host`
              in the scope box above, but kept its own field because a
              barred host is a deliberate statement. */}
          <PillInput
            label="Out of scope" value={outScope} onChange={setOutScope}
            analyse={outAnalyse} accent={neon.red} minRows={3}
            placeholder="admin.acme.example, 10.0.0.0/8, 203.0.113.5"
            helperText={'Barred outright — always wins over in-scope. One per '
              + 'line; no need to prefix, everything here is an exclusion.'} />

          <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
          {section('Slack', 'The channel this engagement posts to. Supply a bot token to '
            + 'reach a different workspace — write-only, never shown again.')}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField size="small" fullWidth type="password" label="Bot token override (optional)"
              value={slackToken} autoComplete="new-password"
              onChange={(e) => setSlackToken(e.target.value)} placeholder="xoxb-…" />
            <TextField size="small" fullWidth label="Channel name" value={slackChannel}
              onChange={(e) => setSlackChannel(e.target.value)}
              placeholder={defaultChannel || '#acme-falcon'}
              helperText={channelPreview} />
          </Stack>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField select size="small" fullWidth label="Send findings to"
              value={hasToken ? delivery : 'site'} disabled={!hasToken}
              onChange={(e) => setDelivery(e.target.value as Delivery)}
              helperText={hasToken
                ? DELIVERY_HELP[delivery]
                : 'Add a bot token above to post anywhere other than the site workspace.'}>
              {DELIVERY.map((d) => (
                <MenuItem key={d.value} value={d.value} sx={{ fontSize: 13 }}>{d.label}</MenuItem>
              ))}
            </TextField>
            <TextField select size="small" fullWidth label="Channel visibility"
              value={privacy} onChange={(e) => setPrivacy(e.target.value as Privacy)}
              helperText={privacy === 'default'
                ? `Follows the site setting (currently ${sitePrivate ? 'private' : 'public'}).`
                : privacy === 'private'
                  ? 'Only invited members can read it.'
                  : 'Anyone in the workspace can read it — including findings and credentials.'}>
              <MenuItem value="default" sx={{ fontSize: 13 }}>
                Site default ({sitePrivate ? 'private' : 'public'})
              </MenuItem>
              <MenuItem value="private" sx={{ fontSize: 13 }}>Private</MenuItem>
              <MenuItem value="public" sx={{ fontSize: 13 }}>Public</MenuItem>
            </TextField>
          </Stack>

          <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
          <Box>
            <Button size="small" onClick={() => setCloudOpen((v) => !v)}
              endIcon={<ExpandMoreIcon sx={{
                transform: cloudOpen ? 'rotate(180deg)' : 'none',
                transition: 'transform 150ms' }} />}
              sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                    letterSpacing: '0.16em', color: neon.cyan, px: 0,
                    textShadow: glow(neon.cyan, 0.45) }}>
              Cloud account (overrides site)
            </Button>
            <Typography sx={{ fontSize: 10.5, color: alpha(neon.muted, 0.85) }}>
              Optional. Without one, ghosts deployed to a cloud use the site
              account (Site Config → cloud account). Saved only if a credential
              is entered; the secret is write-only.
            </Typography>
          </Box>
          <Collapse in={cloudOpen} unmountOnExit>
            <TextField select size="small" label="Cloud provider" value={cloud.provider}
              sx={{ minWidth: 260, mb: 1.5, mt: 1 }} disabled={busy}
              onChange={(e) => setCloud(blankCloudDraft(e.target.value as CloudProvider))}>
              {PROVIDERS.map((p) => (
                <MenuItem key={p} value={p}>{PROVIDER_FORMS[p].name}</MenuItem>))}
            </TextField>
            <CloudAccountFields value={cloud} onChange={setCloud} disabled={busy} />
          </Collapse>
          {cloudProblem && (
            <Alert severity="warning" sx={{ fontSize: 12 }}>{cloudProblem}</Alert>
          )}

          <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
          {section('Points of contact', 'On the customer side.')}
          {contacts.map((c, i) => (
            <Stack key={i} direction="row" spacing={1} sx={{
              alignItems: "flex-start"
            }}>
              <Stack spacing={1} sx={{ flex: 1 }}>
                <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
                  <TextField size="small" fullWidth label="Name" value={c.name}
                    onChange={(e) => setContacts(up(contacts, i, { name: e.target.value }))} />
                  <TextField size="small" fullWidth label="Title" value={c.title}
                    onChange={(e) => setContacts(up(contacts, i, { title: e.target.value }))} />
                </Stack>
                <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{
                  alignItems: "center"
                }}>
                  <TextField size="small" fullWidth label="Email" value={c.email}
                    onChange={(e) => setContacts(up(contacts, i, { email: e.target.value }))} />
                  <TextField size="small" fullWidth label="Phone" value={c.phone}
                    onChange={(e) => setContacts(up(contacts, i, { phone: e.target.value }))} />
                  <FormControlLabel sx={{ whiteSpace: 'nowrap' }}
                    control={<Checkbox size="small" checked={c.primary_contact}
                      onChange={(e) => setContacts(up(contacts, i, { primary_contact: e.target.checked }))}
                      sx={{ color: neon.muted, '&.Mui-checked': { color: neon.pink } }} />}
                    label={<Typography sx={{ fontSize: 12 }}>Primary</Typography>} />
                </Stack>
              </Stack>
              <IconButton size="small" onClick={() => setContacts(contacts.filter((_, j) => j !== i))}
                sx={{ mt: 0.5, color: neon.muted, '&:hover': { color: neon.red } }}>
                <DeleteIcon fontSize="small" />
              </IconButton>
            </Stack>
          ))}
          <Box>
            <Button size="small" startIcon={<AddIcon />}
              onClick={() => setContacts([...contacts, blankContact()])}
              sx={{ color: neon.green, fontSize: 11 }}>Add contact</Button>
          </Box>

          <Divider sx={{ borderColor: alpha(neon.purple, 0.2) }} />
          {section('Team', 'You are the project admin. Add anyone else and their role; '
            + 'an unknown username is reported, not fatal.')}
          {members.map((m, i) => (
            <Stack key={i} direction="row" spacing={1} sx={{
              alignItems: "center"
            }}>
              <Autocomplete
                freeSolo size="small" sx={{ flex: 1 }} options={sortedStrings(options)}
                value={m.username}
                onInputChange={(_, v) => setMembers(up(members, i, { username: v }))}
                renderInput={(p) => <TextField {...p} label="Username" />} />
              <TextField select size="small" sx={{ minWidth: 160 }} label="Role" value={m.role}
                onChange={(e) => setMembers(up(members, i, { role: e.target.value }))}>
                {ROLES.map((r) => (
                  <MenuItem key={r.value} value={r.value} sx={{ fontSize: 13 }}>{r.label}</MenuItem>
                ))}
              </TextField>
              <IconButton size="small" onClick={() => setMembers(members.filter((_, j) => j !== i))}
                sx={{ color: neon.muted, '&:hover': { color: neon.red } }}>
                <DeleteIcon fontSize="small" />
              </IconButton>
            </Stack>
          ))}
          <Box>
            <Button size="small" startIcon={<AddIcon />}
              onClick={() => setMembers([...members, { username: '', role: 'user' }])}
              sx={{ color: neon.green, fontSize: 11 }}>Add member</Button>
            {picker.isError && (
              <Tooltip title="You do not administer a project yet, so the directory is not listed. Type usernames directly.">
                <Chip size="small" label="type usernames" sx={{
                  ml: 1, height: 19, fontSize: 10, color: neon.muted,
                  border: `1px solid ${alpha(neon.muted, 0.4)}`,
                }} />
              </Tooltip>
            )}
          </Box>
        </Stack>
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button type="submit" variant="outlined" disabled={busy || !customer.trim() || !opname.trim() || !!cloudProblem}
          sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.6),
                '&:hover': { borderColor: neon.cyan } }}>
          {busy ? '…' : 'Create engagement'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function up<T>(arr: T[], i: number, patch: Partial<T>): T[] {
  return arr.map((x, j) => (j === i ? { ...x, ...patch } : x))
}
