import { useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, Stack, Switch, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { req } from '../lib/api'
import { neon } from '../theme'

interface McpTool {
  name: string; title: string; description: string
  enabled: boolean; require_approval: boolean; calls: number | null
}
interface Server {
  id: number; slug: string; name: string; enabled: boolean; agents: string[]
  tools: McpTool[]; tools_at: string | null
  last_ok_at: string | null; last_error: string | null; last_error_at: string | null
  latency_ms: number | null
  /** Null with no project in view. */
  allowed: boolean | null
  /** Site admins only. */
  url?: string; header?: string; has_secret?: boolean
}

const AGENTS = [['assistant', 'Assistant'], ['slack', 'Slack assistant'],
  ['mission', 'AI Tasks']] as const
const when = (t: string | null) => (t ? new Date(t).toLocaleString() : 'never')
const at = (id: number, rest = '') => `/api/mcp-servers/${id}${rest}`

/** Somebody else's MCP servers, whose tools our agents may be given. */
export function McpServers({ project }: { project: string | null }) {
  const qc = useQueryClient()
  const [form, setForm] = useState<Server | 'new' | null>(null)
  const [removing, setRemoving] = useState<Server | null>(null)
  const [said, setSaid] = useState<string | null>(null)
  const list = useQuery({ queryKey: ['mcp-servers', project],
    queryFn: () => req<{ items: Server[]; can_edit: boolean; days: number }>(
      `/api/mcp-servers${project ? `?project=${encodeURIComponent(project)}` : ''}`) })
  const act = useMutation({
    mutationFn: (v: { path: string; method: string; body?: object }) =>
      req<{ changed?: string[]; tools?: number; ok?: boolean }>(v.path, {
        method: v.method, ...(v.body ? { body: JSON.stringify(v.body) } : {}) }),
    onSuccess: (out, v) => {
      setRemoving(null)
      setSaid(v.path.endsWith('/check') && out.ok
        ? `${out.tools} tools read. New or changed, and waiting for approval on each call: ${
          out.changed?.length ? out.changed.join(', ') : 'none'}.` : null)
    },
    onSettled: () => qc.invalidateQueries({ queryKey: ['mcp-servers'] }),
  })
  const admin = list.data?.can_edit ?? false
  const problem = act.error ?? list.error
  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', p: 1.5 }}>
      <Stack direction="row" spacing={2} useFlexGap sx={{ flexWrap: 'wrap', mb: 1.5 }}>
        <Typography sx={{ fontSize: 12, color: neon.muted, flex: 1, minWidth: 260 }}>
          A server here is outside Oddjob. What an agent passes to its tools is sent there. A site
          admin adds and switches on a server, and an admin of each project allows it. Agentic
          sessions never use one.
        </Typography>
        {admin && <Button variant="contained" size="small" onClick={() => setForm('new')}>
          Add server
        </Button>}
      </Stack>
      {problem && <Alert severity="error" sx={{ mb: 1.5 }}>{problem.message}</Alert>}
      {said && <Alert severity="info" onClose={() => setSaid(null)} sx={{ mb: 1.5 }}>{said}</Alert>}
      {list.data?.items.length === 0 && (
        <Typography variant="body2" color="text.secondary">
          {admin ? 'No servers yet.' : 'No server is switched on.'}
        </Typography>
      )}
      {list.data?.items.map((s) => (
        <Box key={s.id} sx={{ border: 1, borderColor: 'divider', borderRadius: 1, p: 1.5, mb: 1.5 }}>
          <Stack direction="row" spacing={1} useFlexGap
            sx={{ flexWrap: 'wrap', alignItems: 'center' }}>
            <Typography sx={{ color: neon.cyan }}>{s.name}</Typography>
            <Chip size="small" variant="outlined" label={s.last_error ? 'not working'
              : s.last_ok_at ? 'working' : 'never tried'}
              sx={{ color: s.last_error ? neon.pink : s.last_ok_at ? neon.green : neon.muted }} />
            <Box sx={{ flex: 1 }} />
            {s.allowed !== null && project && (
              <FormControlLabel label={`Allowed for ${project}`} control={
                <Switch size="small" checked={s.allowed} disabled={act.isPending}
                  onChange={(e) => act.mutate({ method: 'PUT', body: { allowed: e.target.checked },
                    path: at(s.id, `/allow?project=${encodeURIComponent(project)}`) })} />} />
            )}
            {admin && <>
              <FormControlLabel label="On" control={
                <Switch size="small" checked={s.enabled} disabled={act.isPending}
                  onChange={(e) => act.mutate({ method: 'PATCH', path: at(s.id),
                    body: { enabled: e.target.checked } })} />} />
              <Button size="small" disabled={act.isPending}
                onClick={() => act.mutate({ method: 'POST', path: at(s.id, '/check') })}>
                Read tools
              </Button>
              <Button size="small" onClick={() => setForm(s)}>Edit</Button>
              <Button size="small" color="error" onClick={() => setRemoving(s)}>Remove</Button>
            </>}
          </Stack>
          <Typography variant="caption" component="div" sx={{ overflowWrap: 'anywhere' }}>
            {[s.url, s.has_secret === undefined ? '' : s.has_secret ? 'key stored' : 'no key',
              `used by ${AGENTS.filter(([k]) => s.agents.includes(k)).map(([, l]) => l).join(', ')
                || 'nobody'}`,
              `last worked ${when(s.last_ok_at)}${s.latency_ms !== null && s.last_ok_at
                ? ` in ${s.latency_ms} ms` : ''}`].filter(Boolean).join(' · ')}
          </Typography>
          {s.last_error && <Alert severity="warning" sx={{ mt: 1 }}>
            {s.last_error} ({when(s.last_error_at)})
          </Alert>}
          {s.tools.map((t) => (
            <Stack key={t.name} direction="row" spacing={1} useFlexGap
              sx={{ flexWrap: 'wrap', alignItems: 'center', py: 0.5 }}>
              <Box sx={{ flex: 1, minWidth: 240 }}>
                <Typography variant="body2">{t.title}</Typography>
                <Typography variant="caption" component="div" sx={{ color: neon.muted,
                  whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{t.description}</Typography>
              </Box>
              {t.calls !== null && <Typography variant="caption">
                {t.calls} calls in {list.data.days} days
              </Typography>}
              {([['enabled', 'On'], ['require_approval', 'Require Approval']] as const).map(
                ([key, label]) => (
                  <FormControlLabel key={key} label={label} control={
                    <Switch size="small" checked={t[key]} disabled={!admin || act.isPending}
                      slotProps={{ input: { 'aria-label': `${label}: ${t.name}` } }}
                      onChange={(e) => act.mutate({ method: 'PATCH',
                        path: at(s.id, `/tools/${encodeURIComponent(t.name)}`),
                        body: { [key]: e.target.checked } })} />} />
                ))}
            </Stack>
          ))}
        </Box>
      ))}
      {form && <ServerForm server={form === 'new' ? null : form} onClose={() => setForm(null)}
        onDone={() => { setForm(null); void qc.invalidateQueries({ queryKey: ['mcp-servers'] }) }} />}
      <Dialog open={!!removing} onClose={() => setRemoving(null)}>
        <DialogTitle>Remove {removing?.name}?</DialogTitle>
        <DialogContent>Its key, its tools and every project's permission go with it.</DialogContent>
        <DialogActions>
          <Button onClick={() => setRemoving(null)}>Cancel</Button>
          <Button color="error" disabled={act.isPending} onClick={() => removing
            && act.mutate({ method: 'DELETE', path: at(removing.id) })}>Remove</Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

function ServerForm({ server, onClose, onDone }: {
  server: Server | null; onClose: () => void; onDone: () => void
}) {
  const [v, setV] = useState({ slug: server?.slug ?? '', name: server?.name ?? '',
    url: server?.url ?? '', header: server?.header ?? 'Authorization', secret: '',
    agents: server?.agents ?? ['assistant'] })
  const save = useMutation({
    mutationFn: () => {
      const { slug, secret, ...rest } = v
      // A blank key on an edit keeps the stored one.
      const body = server ? { ...rest, ...(secret ? { secret } : {}) } : { ...rest, slug, secret }
      return req(server ? at(server.id) : '/api/mcp-servers', {
        method: server ? 'PATCH' : 'POST', body: JSON.stringify(body) })
    },
    onSuccess: onDone,
  })
  const text = (key: 'slug' | 'name' | 'url' | 'header' | 'secret', label: string,
    helper: string, more: object = {}) => (
    <TextField size="small" fullWidth margin="dense" label={label} helperText={helper}
      value={v[key]} onChange={(e) => setV({ ...v, [key]: e.target.value })} {...more} />
  )
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{server ? `Edit ${server.name}` : 'Add an MCP server'}</DialogTitle>
      <DialogContent>
        {save.error && <Alert severity="error">{save.error.message}</Alert>}
        {text('name', 'Name', 'What people see.')}
        {text('slug', 'Short name', 'Lowercase letters and digits. Part of each tool\'s name, so '
          + 'it cannot change.', { disabled: !!server })}
        {text('url', 'Address', 'https:// only. Another host starts over: off, without its key, '
          + 'its tools or any project\'s permission.')}
        {text('header', 'Key header', 'The header its key is sent in.')}
        {text('secret', 'Key', server?.has_secret ? 'Stored. Leave blank to keep it.'
          : 'The whole header value, such as Bearer and the token. Never shown again.',
          { type: 'password', autoComplete: 'new-password' })}
        <Typography variant="body2" sx={{ mt: 1 }}>Who may use its tools</Typography>
        {AGENTS.map(([key, label]) => (
          <FormControlLabel key={key} label={label} control={
            <Checkbox size="small" checked={v.agents.includes(key)} onChange={(e) =>
              setV({ ...v, agents: e.target.checked ? [...v.agents, key]
                : v.agents.filter((a) => a !== key) })} />} />
        ))}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" disabled={save.isPending || !v.name || !v.slug || !v.url}
          onClick={() => save.mutate()}>Save</Button>
      </DialogActions>
    </Dialog>
  )
}
