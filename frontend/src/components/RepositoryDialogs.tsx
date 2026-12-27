import { useState } from 'react'
import {
  Alert, Button, Checkbox, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  MenuItem, Stack, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { push } from '../lib/route'
import {
  ACCESS_LABEL, PROVIDER_LABEL, SCANNERS, SCANNER_LABEL, openRepository, pullOrigin, repositoriesApi,
  type CredentialIn, type GhostChoice, type RepoCheck, type RepositoryDetail,
} from '../lib/repositories'

const useRefresh = () => {
  const qc = useQueryClient()
  return () => qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith('repositor') })
}

function Scanners({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  return <Stack>
    {SCANNERS.map((s) => <FormControlLabel key={s} label={SCANNER_LABEL[s]} control={
      <Checkbox size="small" checked={value.includes(s)}
        onChange={(e) => onChange(e.target.checked ? [...value, s] : value.filter((x) => x !== s))} />} />)}
  </Stack>
}

/** Where to fetch from, and which address that shows the provider. */
function From({ value, onChange, ghosts, serverCan }: {
  value: string; onChange: (v: string) => void; ghosts: GhostChoice[]; serverCan: boolean
}) {
  return <TextField select size="small" label="Fetch from" value={value} onChange={(e) => onChange(e.target.value)}
    helperText={pullOrigin(value, ghosts, serverCan)}>
    <MenuItem value="auto">Automatic (a Ghost when one is online)</MenuItem>
    {ghosts.map((g) => <MenuItem key={g.id} value={String(g.id)}>Ghost {g.name}{g.address ? ` (${g.address})` : ''}</MenuItem>)}
    {serverCan && <MenuItem value="server">This Oddjob server</MenuItem>}
  </TextField>
}

const viaOf = (from: string) => from === 'auto' || from === 'server'
  ? { via: from as 'auto' | 'server' } : { via: 'ghost' as const, agent_id: Number(from) }

function CredentialFields({ project, scheme, value, onChange }: {
  project: string; scheme: string; value: CredentialIn | null; onChange: (v: CredentialIn | null) => void
}) {
  const kind = scheme === 'ssh' ? 'deploy_key' as const : 'token' as const
  const stored = useQuery({ queryKey: ['credentials', project], queryFn: () => api.credentials(project) })
  const [mode, setMode] = useState('none')
  const rows = stored.data?.items ?? []
  return <>
    <TextField select size="small" label="Credential" value={mode} onChange={(e) => {
      const m = e.target.value
      setMode(m)
      onChange(m === 'none' ? null : m === 'new' ? { kind, secret: '' } : { kind, credential_id: Number(m) })
    }} helperText="Used only to read. It is stored encrypted and never shown again.">
      <MenuItem value="none">None</MenuItem>
      <MenuItem value="new">{kind === 'token' ? 'Enter an access token' : 'Enter a deploy key'}</MenuItem>
      {rows.map((c) => <MenuItem key={c.id} value={String(c.id)}>
        Stored: {[c.username, c.service, c.host].filter(Boolean).join(' · ') || `credential ${c.id}`}</MenuItem>)}
    </TextField>
    {mode === 'new' && value && <TextField size="small" label={kind === 'token' ? 'Access token' : 'Private key'}
      type={kind === 'token' ? 'password' : 'text'} multiline={kind === 'deploy_key'} maxRows={6} autoComplete="off"
      value={value.secret ?? ''} onChange={(e) => onChange({ ...value, secret: e.target.value })} />}
    {value && kind === 'token' && <TextField size="small" label="Username (only if the provider needs one)" autoComplete="off"
      value={value.username ?? ''} onChange={(e) => onChange({ ...value, username: e.target.value || undefined })} />}
    {value && kind === 'deploy_key' && <TextField size="small" label="Server host key (optional)"
      helperText="Without one, the key seen on the first pull is remembered and must match from then on."
      value={value.ssh_host_key ?? ''} onChange={(e) => onChange({ ...value, ssh_host_key: e.target.value || undefined })} />}
  </>
}

/** Whether the engagement may read it. Said before anything is stored. */
function Standing({ check, confirmed, onConfirm }: {
  check: RepoCheck; confirmed: boolean; onConfirm: (v: boolean) => void
}) {
  if (check.in_scope) return <Alert severity="success">In this project's scope. {check.why}</Alert>
  if (!check.confirmable) return <Alert severity="error">{check.why}</Alert>
  return <Alert severity="warning">
    {check.why} Finding a way into a repository is not permission to read it. Confirm only if the client owns it or
    has agreed to this in writing.
    <FormControlLabel sx={{ display: 'flex', mt: 0.5 }} control={<Checkbox size="small" checked={confirmed}
      onChange={(e) => onConfirm(e.target.checked)} />}
      label="I confirm this repository is authorized for this engagement. My name and the time are recorded." />
  </Alert>
}

export function AddRepositoryDialog({ project, initial, onClose }: {
  project: string; onClose: () => void
  /** From a finding: its exposed .git address. */
  initial?: { url: string; access: string; found_by_vuln_id: number }
}) {
  const refresh = useRefresh()
  const [source, setSource] = useState('url')
  const [url, setUrl] = useState(initial?.url ?? '')
  const [access, setAccess] = useState(initial?.access ?? 'public')
  const [asked, setAsked] = useState(initial ? { url: initial.url, access: initial.access } : null)
  const [ref, setRef] = useState('')
  const [notes, setNotes] = useState('')
  const [credential, setCredential] = useState<CredentialIn | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [from, setFrom] = useState('auto')
  const [history, setHistory] = useState(false)
  const [scan, setScan] = useState<string[]>([])
  const [file, setFile] = useState<File | null>(null)
  const [name, setName] = useState('')
  const check = useQuery({ queryKey: ['repository-check', project, asked?.url, asked?.access], retry: false,
    enabled: !!asked, queryFn: () => repositoriesApi.check(project, asked!.url, asked!.access) })
  const upload = source === 'upload'
  const current = asked && asked.url === url.trim() && asked.access === access ? check.data : undefined
  const add = useMutation({
    mutationFn: async (pull: boolean) => {
      if (upload) return { row: await repositoriesApi.upload(project, file!, {
        name: name.trim(), confirm_authorized: String(confirmed), then_scan: scan.join(',') }), problem: '' }
      const row = await repositoriesApi.add(project, { url: url.trim(), access, ref: ref.trim() || null,
        notes: notes.trim() || null, credential, confirm_authorized: confirmed,
        found_by_vuln_id: initial?.found_by_vuln_id ?? null })
      let problem = ''
      if (pull) {
        // The record exists by now, so a refused pull is told on its page.
        try { await repositoriesApi.pull(row.id, { ...viaOf(from), full_history: history, then_scan: scan }) }
        catch (e) { problem = (e as Error).message }
      }
      return { row, problem }
    },
    onSuccess: ({ row, problem }) => {
      void refresh()
      if (problem) return
      onClose()
      openRepository(project, row.id)
    },
  })
  const readable = !!current && (current.in_scope || (current.confirmable && confirmed))
  const ready = upload ? !!file && !!name.trim() && confirmed : !!current && !current.existing_id && (current.in_scope || current.confirmable)
  return <Dialog open onClose={add.isPending ? undefined : onClose} maxWidth="sm" fullWidth>
    <DialogTitle>{initial ? 'Pull repository' : 'Add repository'}</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      {!initial && <TextField select size="small" label="Source" value={source} onChange={(e) => {
        setSource(e.target.value)
        setConfirmed(false)
      }}>
        <MenuItem value="url">Address</MenuItem>
        <MenuItem value="upload">Upload an archive (zip or tar)</MenuItem>
      </TextField>}
      {upload ? <>
        <Button component="label" variant="outlined" size="small">{file ? file.name : 'Choose a file'}
          <input type="file" hidden accept=".zip,.tar,.tgz,.gz,.bz2,.xz" onChange={(e) => {
            const f = e.target.files?.[0] ?? null
            setFile(f)
            if (f && !name) setName(f.name.replace(/\.(zip|tgz|tar(\.\w+)?)$/i, ''))
          }} /></Button>
        <TextField size="small" label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <FormControlLabel control={<Checkbox size="small" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />}
          label="I confirm this source code is authorized for this engagement. My name and the time are recorded." />
        <Scanners value={scan} onChange={setScan} />
      </> : <>
        <TextField size="small" label="Address" value={url} disabled={!!initial} autoFocus={!initial}
          placeholder="https://git.acme.example/team/app" onChange={(e) => { setUrl(e.target.value); setConfirmed(false) }}
          helperText="https or ssh. Leave any token out of the address." />
        {!initial && <TextField select size="small" label="How we have access" value={access}
          onChange={(e) => { setAccess(e.target.value); setConfirmed(false) }}>
          {Object.entries(ACCESS_LABEL).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
        </TextField>}
        {!current && <Button variant="outlined" disabled={!url.trim() || check.isFetching}
          startIcon={check.isFetching ? <CircularProgress size={14} /> : undefined}
          onClick={() => setAsked({ url: url.trim(), access })}>Check this address</Button>}
        {check.error && asked?.url === url.trim() && <Alert severity="error">{check.error.message}</Alert>}
        {current && <>
          <Typography variant="body2">{PROVIDER_LABEL[current.provider] ?? current.provider}: {[current.owner, current.name].filter(Boolean).join('/')}</Typography>
          {current.existing_id ? <Alert severity="info" action={<Button size="small" onClick={() => {
            onClose()
            openRepository(project, current.existing_id!)
          }}>Open it</Button>}>This repository is already in the project.</Alert> : <>
            <Standing check={current} confirmed={confirmed} onConfirm={setConfirmed} />
            {(current.in_scope || current.confirmable) && <>
              {access !== 'exposed_git' && <CredentialFields key={current.scheme} project={project} scheme={current.scheme}
                value={credential} onChange={setCredential} />}
              <TextField size="small" label="Branch, tag or commit" placeholder="Default branch" value={ref} onChange={(e) => setRef(e.target.value)} />
              <TextField size="small" label="Notes" multiline maxRows={4} value={notes} onChange={(e) => setNotes(e.target.value)} />
              <From value={from} onChange={setFrom} ghosts={current.ghosts} serverCan={current.server_can_fetch} />
              <FormControlLabel control={<Checkbox size="small" checked={history} onChange={(e) => setHistory(e.target.checked)} />}
                label="Full history (larger, and lets the secrets scan read earlier commits)" />
              <Typography variant="body2" color="text.secondary">After pulling, scan for:</Typography>
              <Scanners value={scan} onChange={setScan} />
            </>}
          </>}
        </>}
      </>}
      {add.error && <Alert severity="error">{add.error.message}</Alert>}
      {add.data?.problem && <Alert severity="warning" action={<Button size="small" onClick={() => {
        onClose()
        openRepository(project, add.data.row.id)
      }}>Open it</Button>}>The repository was added but not pulled: {add.data.problem}</Alert>}
    </Stack></DialogContent>
    <DialogActions>
      <Button onClick={onClose} disabled={add.isPending}>{add.data?.problem ? 'Close' : 'Cancel'}</Button>
      {!add.data && !upload && <Button disabled={!ready || add.isPending} onClick={() => add.mutate(false)}>Add only</Button>}
      {!add.data && <Button variant="contained" disabled={!ready || (!upload && !readable) || add.isPending} onClick={() => add.mutate(true)}>
        {add.isPending ? 'Working…' : upload ? 'Upload' : 'Add and pull'}</Button>}
    </DialogActions>
  </Dialog>
}

export function PullDialog({ repo, onClose }: { repo: RepositoryDetail; onClose: () => void }) {
  const refresh = useRefresh()
  const [ref, setRef] = useState(repo.ref ?? '')
  const [from, setFrom] = useState('auto')
  const [history, setHistory] = useState(repo.full_history)
  const [scan, setScan] = useState<string[]>([])
  const serverCan = repo.url.startsWith('https://') && repo.access !== 'exposed_git'
  const pull = useMutation({
    mutationFn: () => repositoriesApi.pull(repo.id, { ...viaOf(from), ref: ref.trim() || null, full_history: history, then_scan: scan }),
    onSuccess: () => { void refresh(); onClose() },
  })
  return <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
    <DialogTitle>Pull {repo.name}</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <TextField size="small" label="Branch, tag or commit" placeholder={repo.default_branch ?? 'Default branch'} value={ref} onChange={(e) => setRef(e.target.value)} />
      <From value={from} onChange={setFrom} ghosts={repo.ghosts} serverCan={serverCan} />
      <FormControlLabel control={<Checkbox size="small" checked={history} onChange={(e) => setHistory(e.target.checked)} />} label="Full history" />
      <Typography variant="body2" color="text.secondary">After pulling, scan for:</Typography>
      <Scanners value={scan} onChange={setScan} />
      {pull.error && <Alert severity="error">{pull.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={pull.isPending} onClick={() => pull.mutate()}>Pull</Button></DialogActions>
  </Dialog>
}

export function ScanDialog({ repo, onClose }: { repo: RepositoryDetail; onClose: () => void }) {
  const refresh = useRefresh()
  const [scan, setScan] = useState<string[]>([...SCANNERS])
  const [changed, setChanged] = useState(false)
  const run = useMutation({
    mutationFn: () => repositoriesApi.scan(repo.id, { tools: scan, changed_only: changed, history: repo.full_history }),
    onSuccess: () => { void refresh(); onClose() },
  })
  return <Dialog open onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>Scan {repo.name}</DialogTitle>
    <DialogContent><Stack spacing={1.5}>
      <Typography variant="body2">Runs on the copy in Oddjob. Nothing is fetched from the provider. The dependency
        scan sends package names and versions to osv.dev unless that is turned off in settings.</Typography>
      <Scanners value={scan} onChange={setScan} />
      <FormControlLabel control={<Checkbox size="small" checked={changed} onChange={(e) => setChanged(e.target.checked)} />}
        label="Only files changed by the last pull" />
      {!repo.full_history && <Typography variant="body2" color="text.secondary">Secrets in earlier commits are not
        searched, because this copy was pulled without full history.</Typography>}
      {run.error && <Alert severity="error">{run.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={!scan.length || run.isPending} onClick={() => run.mutate()}>Scan</Button></DialogActions>
  </Dialog>
}

/** A session that reads the code and tests the host running it. */
export function TestFromSourceDialog({ repo, targetId, onClose }: {
  repo: RepositoryDetail; targetId?: number; onClose: () => void
}) {
  const hosts = repo.links.filter((l) => l.target_id && l.host)
  const [target, setTarget] = useState(String(targetId ?? hosts[0]?.target_id ?? ''))
  const run = useMutation({ mutationFn: () => repositoriesApi.test(repo.id, Number(target)), onSuccess: (t) => {
    onClose()
    push({ view: 'aitasks', project: repo.project_code, aitask: t.session_id })
  } })
  const m = repo.source_model
  const name = [[m.provider, m.model].filter(Boolean).join(', ') || 'No model is set up', ...m.fallbacks].join('; then ')
  return <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
    <DialogTitle>Test from source</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <Typography variant="body2">Starts an AI task that looks for flaws in {repo.name}, then tests them on one
        host through a Ghost. This project's approval settings apply, as to any task.</Typography>
      {hosts.length ? <TextField select size="small" label="Host that runs this code" value={target} onChange={(e) => setTarget(e.target.value)}>
        {hosts.map((l) => <MenuItem key={l.id} value={String(l.target_id)}>{l.host}</MenuItem>)}
      </TextField> : <Alert severity="info">Link this repository to the host that runs it first, on the Summary tab.</Alert>}
      {m.refusal ? <Alert severity="error">{m.refusal}</Alert>
        : <Alert severity={m.local ? 'info' : 'warning'}>{m.local
          ? `Source code will be read by your local model (${name}).`
          : `Source code from this repository will be sent to an outside model (${name}). Site Config, Agent can limit this to local models.`}</Alert>}
      {run.error && <Alert severity="error">{run.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={!target || !!m.refusal || run.isPending} onClick={() => run.mutate()}>Start task</Button></DialogActions>
  </Dialog>
}

export function DeleteRepositoryDialog({ repo, onClose, onDeleted }: {
  repo: RepositoryDetail; onClose: () => void; onDeleted: () => void
}) {
  const refresh = useRefresh()
  const [typed, setTyped] = useState('')
  const del = useMutation({ mutationFn: () => repositoriesApi.remove(repo.id, typed.trim()),
    onSuccess: () => { void refresh(); onDeleted() } })
  return <Dialog open onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>Delete {repo.name}?</DialogTitle>
    <DialogContent><Stack spacing={2}>
      <Typography variant="body2">This removes the copy ({repo.file_count.toLocaleString()} files), its pull and scan
        history, suggestions, dependencies, links and any stored credential. Its {repo.findings.toLocaleString()} findings
        are kept. Nothing changes at the provider.</Typography>
      <TextField size="small" label={`Type ${repo.name} to confirm`} value={typed} onChange={(e) => setTyped(e.target.value)} />
      {del.error && <Alert severity="error">{del.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button color="error" variant="contained" disabled={typed.trim() !== repo.name || del.isPending} onClick={() => del.mutate()}>Delete</Button></DialogActions>
  </Dialog>
}

export function EditRepositoryDialog({ repo, onClose }: { repo: RepositoryDetail; onClose: () => void }) {
  const refresh = useRefresh()
  const [url, setUrl] = useState(repo.url)
  const [notes, setNotes] = useState(repo.notes ?? '')
  const [visibility, setVisibility] = useState(repo.visibility)
  const [change, setChange] = useState(false)
  const [credential, setCredential] = useState<CredentialIn | null>(null)
  const fetched = repo.provider !== 'upload' && repo.access !== 'exposed_git'
  const save = useMutation({
    mutationFn: () => repositoriesApi.edit(repo.id, { notes: notes.trim() || null, visibility,
      ...(url.trim() !== repo.url ? { url: url.trim() } : {}), ...(change ? { credential } : {}) }),
    onSuccess: () => { void refresh(); onClose() },
  })
  return <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
    <DialogTitle>Edit {repo.name}</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      {repo.provider !== 'upload' && <TextField size="small" label="Address" value={url} onChange={(e) => setUrl(e.target.value)}
        helperText={url.trim() === repo.url ? '' : `Another repository has to be confirmed as authorized again.${
          repo.credential ? ' On another host, the stored credential is forgotten.' : ''}`} />}
      <TextField select size="small" label="Visibility" value={visibility} onChange={(e) => setVisibility(e.target.value)}>
        {['unknown', 'public', 'private', 'internal'].map((v) => <MenuItem key={v} value={v}>{v[0].toUpperCase() + v.slice(1)}</MenuItem>)}
      </TextField>
      <TextField size="small" label="Notes" multiline minRows={3} maxRows={10} value={notes} onChange={(e) => setNotes(e.target.value)} />
      {fetched && <FormControlLabel control={<Checkbox size="small" checked={change} onChange={(e) => setChange(e.target.checked)} />}
        label={repo.credential ? 'Replace or forget the stored credential' : 'Add a credential'} />}
      {fetched && change && <CredentialFields project={repo.project_code} scheme={/^ssh:|^[^/]+@/.test(url.trim()) ? 'ssh' : 'https'}
        value={credential} onChange={setCredential} />}
      {save.error && <Alert severity="error">{save.error.message}</Alert>}
    </Stack></DialogContent>
    <DialogActions><Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>Save</Button></DialogActions>
  </Dialog>
}
