import { useEffect } from 'react'
import {
  Alert, Box, Chip, CircularProgress, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { AgentThread } from './AgentPanel'
import { neon, glow } from '../theme'

/**
 * The agent, working ONE target, beside that target's window.
 *
 * **One session per target, and it never ends.** The first open
 * creates it; every open after that — tomorrow, or by a colleague —
 * lands in the same conversation, with what was already tried against
 * the box and what came back. That is the point: an operation against
 * a host is days of small steps, and a chat that forgets them between
 * visits makes the agent re-derive the host from scratch every time.
 *
 * It is not in the engagement panel's tab strip. One tab per box
 * touched would bury the engagement-wide threads; the host's window is
 * where its session is found.
 *
 * The agent has the same tools here as in the engagement panel — the
 * data, the findings, Ghost tasking — with one difference enforced on
 * the server, not here: Ghost work from this session can only be aimed
 * at THIS machine. A conversation about one host cannot start a scan
 * of another because something in a banner named it.
 */
export function TargetAgentPane({ project, host }: {
  project: string; host: string
}) {
  const qc = useQueryClient()

  const status = useQuery({
    queryKey: ['agent-status', project],
    queryFn: () => api.agentStatus(project),
  })

  // A POST because the first call creates the row; every later call
  // returns the same one, so calling it on every open is safe.
  const open = useMutation({
    mutationFn: () => api.targetAgentSession(project, host),
    onSuccess: (sess) => {
      // Seed the transcript under the key AgentThread reads, so the
      // conversation renders from this reply instead of fetching it a
      // second time.
      qc.setQueryData(['agent-session', project, sess.id], sess)
    },
  })
  const { mutate } = open
  // Re-run when the window moves to another host: a different target
  // is a different session, and showing the last one's under this
  // name would be exactly the mix-up this binding exists to prevent.
  useEffect(() => { mutate() }, [mutate, project, host])

  const s = status.data
  const sess = open.data && open.data.target_host?.toLowerCase()
    === host.toLowerCase() ? open.data : undefined

  return (
    <Stack sx={{ height: '100%', minHeight: 0 }}>
      <Stack direction="row" spacing={1} sx={{
        alignItems: 'center', px: 1.5, py: 1,
        borderBottom: `1px solid ${alpha(neon.cyan, 0.25)}`,
      }}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
          letterSpacing: '0.16em', color: neon.cyan,
          textShadow: glow(neon.cyan, 0.5),
        }}>AGENT</Typography>
        <Tooltip title={`This conversation stays with ${host}. Everyone on
                         ${project} who opens this host sees it, and Ghost
                         work queued from it can only target this machine.`}>
          <Chip size="small" label={host} sx={{
            height: 18, fontSize: 10, maxWidth: 260,
            bgcolor: alpha(neon.pink, 0.14), color: neon.pink,
            border: `1px solid ${alpha(neon.pink, 0.45)}` }} />
        </Tooltip>
        <Box sx={{ flex: 1 }} />
        {s && (
          <Tooltip title={s.tools.join(', ')}>
            <Typography sx={{ fontSize: 10, color: neon.muted }}>
              {s.model} · {s.allow_writes ? 'can write' : 'read-only'}
              {' · '}{s.tools.length} tools
            </Typography>
          </Tooltip>
        )}
      </Stack>

      {s && !s.configured && (
        <Box sx={{ px: 1.5, py: 1.5 }}>
          <Alert severity="warning" variant="outlined" sx={{ fontSize: 12 }}>
            {s.detail}
          </Alert>
        </Box>
      )}
      {open.isError && (
        <Box sx={{ px: 1.5, py: 1.5 }}>
          <Alert severity="error" variant="outlined" sx={{ fontSize: 12 }}>
            Could not open this host’s session: {String(open.error)}
          </Alert>
        </Box>
      )}
      {!sess && !open.isError && (
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', p: 1.5 }}>
          <CircularProgress size={13} sx={{ color: neon.cyan }} />
          <Typography sx={{ fontSize: 11.5, color: neon.cyan }}>
            Opening {host}’s session…
          </Typography>
        </Stack>
      )}
      {sess && (
        <AgentThread key={sess.id} project={project} thread={sess.id}
          configured={!!s?.configured} active full={false}
          intro={`This session is about ${host} and stays with it. Pick up `
            + 'where the last person left off — the agent reads what is '
            + 'recorded on the host and can queue Ghost work against it.'}
          suggestions={[
            `What do we know about ${host}, and what has already been tried?`,
            'What is the most promising next step against this host?',
            'Which services here have not been identified or scanned properly?',
            'Queue a full TCP port scan of this host on a Ghost.',
          ]}
          placeholder={`Work ${host}…`} />
      )}
    </Stack>
  )
}
