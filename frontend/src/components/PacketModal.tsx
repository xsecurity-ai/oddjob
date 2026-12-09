import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogContent,
  DialogTitle,
  IconButton, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import LaunchIcon from '@mui/icons-material/Launch'
import WrapIcon from '@mui/icons-material/WrapText'
import SendIcon from '@mui/icons-material/Send'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, screenshotUrl, type ReplayResult, type WebShot } from '../lib/api'
import { packetFacts } from '../lib/evidence'
import { drawBody, renderable, split } from '../lib/httpPacket'
import { neon, glow } from '../theme'

/**
 * The exchange, request and response side by side.
 *
 * Fetched on demand rather than coming down with the table: a listing of
 * five thousand addresses carrying every body would be hundreds of
 * megabytes for data nobody is looking at.
 *
 * Headers are separated from the body because that is how anyone reads
 * one — the status line and the headers are scanned, the body is skimmed.
 */

const STATUS_COLOR = (c: number | null | undefined): string => {
  if (c == null) return neon.muted
  if (c >= 500) return neon.red
  if (c >= 400) return c === 401 || c === 403 ? neon.orange : neon.muted
  if (c >= 300) return neon.yellow
  return neon.green
}

/** The captured response, drawn.
 *
 *  **It renders the PACKET, not the site.** The bytes in this pane
 *  are the ones that were captured; re-fetching the URL would show
 *  what the server returns today, which is a different thing and is
 *  exactly the mistake that made the secret-source viewer useless —
 *  it re-read a file that had changed and then announced the value
 *  was missing.
 *
 *  **Nothing is fetched and nothing executes.** Two separate locks,
 *  because either alone is not enough:
 *
 *  `sandbox` with no `allow-scripts` and no `allow-same-origin`
 *  means the client's JavaScript does not run in an operator's
 *  browser, and the frame has no access to this origin if it did.
 *
 *  A `default-src 'none'` CSP means its images, fonts, stylesheets
 *  and frames are not fetched either. That one matters more than it
 *  looks: without it, opening this modal would make the OPERATOR'S
 *  browser connect to the client's server directly — out of band,
 *  from the wrong address, outside the proxy, and outside everything
 *  Oddjob records. A viewer that quietly sends traffic at a client
 *  is not a viewer.
 *
 *  The cost is that a page needing its stylesheet looks unstyled and
 *  a page needing JavaScript looks empty. That is said on the pane
 *  rather than left to be inferred from a blank rectangle.
 */
function Rendered({ raw }: { raw: string | null | undefined }) {
  const [headers, body] = useMemo(() => split(raw), [raw])
  const ok = useMemo(() => renderable(headers, body), [headers, body])

  const doc = useMemo(() => {
    if (!ok) return ''
    // Prepended rather than merged into the document's own head: the
    // capture may have no head at all, and a CSP that depends on the
    // page being well formed is a CSP that fails on exactly the
    // malformed pages worth looking at.
    //
    // The charset is declared first and ours. The bytes reached us as a
    // decoded Unicode string, so the frame must read them back as UTF-8;
    // a `<meta charset=iso-8859-1>` the capture carries would otherwise
    // win and mojibake the page. The first declaration is the one a
    // browser honours, so ours leads.
    //
    // `drawBody` is what keeps headers out of the picture: it renders
    // from the first HTML landmark, so even a response the split left
    // with a stray header line on top draws the page and not the bytes.
    return '<meta charset="utf-8">'
      + '<meta http-equiv="Content-Security-Policy" '
      + `content="default-src 'none'; style-src 'unsafe-inline'; `
      + `img-src data:">`
      + drawBody(body)
  }, [ok, body])

  return (
    <Box sx={{
      flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column',
      border: `1px solid ${alpha(neon.cyan, 0.35)}`, borderRadius: 1,
      background: alpha(neon.bgDeep, 0.55), overflow: 'hidden',
    }}>
      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', px: 1, py: 0.5,
              borderBottom: `1px solid ${alpha(neon.cyan, 0.25)}` }}>
        <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                          letterSpacing: '0.14em', color: neon.cyan }}>
          AS DRAWN
        </Typography>
        <Typography sx={{ fontSize: 10, color: alpha(neon.muted, 0.85) }}>
          from the captured bytes · nothing fetched, nothing executed
        </Typography>
      </Stack>
      {ok ? (
        <Box
          component="iframe"
          title="The captured response, rendered"
          srcDoc={doc}
          sandbox=""
          referrerPolicy="no-referrer"
          sx={{ flex: 1, minHeight: 0, width: '100%', border: 0,
                background: '#fff' }} />
      ) : (
        <Box sx={{ p: 1.5, fontSize: 11.5, color: alpha(neon.muted, 0.9) }}>
          {body.trim()
            ? 'This response is not HTML, so there is nothing to draw. '
              + 'The bytes are in the pane to the left.'
            : 'No response body was captured, so there is nothing to draw. '
              + 'That is a fact about the capture, not about the page.'}
        </Box>
      )}
    </Box>
  )
}

/** The request, open for editing, in the pane it already lived in.
 *
 *  Reaching the editor used to mean closing this, finding the row
 *  again and using its context menu — a lot of steps between reading
 *  a response and the thought it just gave you.
 *
 *  Raw text and not a form. A replay whose request was reassembled
 *  from parsed fields is a different request: header order, casing,
 *  duplicate headers and a deliberately malformed line are all
 *  things somebody resends a packet IN ORDER to test, and a form
 *  would normalise every one of them away.
 */
function EditablePane({ value, onChange, error }: {
  value: string
  onChange: (v: string) => void
  error: Error | null
}) {
  return (
    <Box sx={{
      flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column',
      border: `1px solid ${alpha(neon.pink, 0.6)}`, borderRadius: 1,
      background: alpha(neon.bgDeep, 0.55), overflow: 'hidden',
    }}>
      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', px: 1, py: 0.5,
              borderBottom: `1px solid ${alpha(neon.pink, 0.35)}` }}>
        <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                          letterSpacing: '0.14em', color: neon.pink }}>
          REQUEST · EDITING
        </Typography>
        <Typography sx={{ fontSize: 10, color: alpha(neon.muted, 0.85) }}>
          sent exactly as written
        </Typography>
      </Stack>
      <Box component="textarea" value={value} spellCheck={false}
        onChange={(e: React.ChangeEvent<HTMLTextAreaElement>) =>
          onChange(e.target.value)}
        sx={{
          flex: 1, minHeight: 0, width: '100%', resize: 'none',
          background: 'transparent', color: neon.text, border: 0,
          outline: 'none', p: 1,
          fontFamily: `'Share Tech Mono', monospace`, fontSize: 11.5,
          lineHeight: 1.5, whiteSpace: 'pre', overflow: 'auto',
        }} />
      {error && (
        <Alert severity="error" variant="outlined"
          sx={{ m: 0.8, fontSize: 11, py: 0 }}>
          {error.message}
        </Alert>
      )}
    </Box>
  )
}

function Pane({ title, color, raw, wrap }: {
  title: string; color: string; raw: string | null | undefined; wrap: boolean
}) {
  const [headers, body] = useMemo(() => split(raw), [raw])
  const copy = () => { if (raw) navigator.clipboard?.writeText(raw) }

  return (
    <Box sx={{
      flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column',
      border: `1px solid ${alpha(color, 0.35)}`, borderRadius: 1,
      background: alpha(neon.bgDeep, 0.55), overflow: 'hidden',
    }}>
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "center",
          px: 1.2,
          py: 0.6,
          borderBottom: `1px solid ${alpha(color, 0.3)}`,
          background: alpha(color, 0.08)
        }}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
          letterSpacing: '0.16em', color: color, textShadow: glow(color, 0.4),
        }}>{title}</Typography>
        <Box sx={{ flex: 1 }} />
        {raw && (
          <>
            <Typography sx={{ fontSize: 9.5, color: alpha(neon.muted, 0.8) }}>
              {(raw.length / 1024).toFixed(1)} KB
            </Typography>
            <Tooltip title="Copy">
              <IconButton size="small" onClick={copy}
                sx={{ color: alpha(neon.muted, 0.8), '&:hover': { color: color } }}>
                <ContentCopyIcon sx={{ fontSize: 13 }} />
              </IconButton>
            </Tooltip>
          </>
        )}
      </Stack>

      <Box sx={{ flex: 1, overflow: 'auto', p: 1.2 }}>
        {/* This said only a proxy history carries the exchange, and
            that the scanners report an address exists and nothing more.
            It was wrong, and in a way that discouraged asking: katana,
            nuclei and httpx all know what they sent and what came back,
            and the first two were simply not being asked for it. They
            are now. What is left is the genuinely unknowable — a port
            scan has no exchange to record, and a crawl that ran before
            the agent reported one carries only the address. */}
        {!raw ? (
          <Typography sx={{ fontSize: 11.5, color: alpha(neon.muted, 0.75) }}>
            Not captured for this address. A crawl, a nuclei match, an
            httpx probe and an imported proxy history all record the
            exchange. A port scan has none to record, content discovery
            keeps the status and size but not the body, and anything
            crawled before the agent began reporting responses carries
            only the URL — re-crawl it to fill this in.
          </Typography>
        ) : (
          <>
            <Box component="pre" sx={{
              m: 0, fontFamily: `'Share Tech Mono', monospace`, fontSize: 11,
              lineHeight: 1.6, color: alpha(color, 0.95),
              whiteSpace: wrap ? 'pre-wrap' : 'pre',
              wordBreak: wrap ? 'break-all' : 'normal',
            }}>{headers}</Box>
            {body && (
              <Box component="pre" sx={{
                mt: 1.2, pt: 1.2, m: 0,
                borderTop: `1px dashed ${alpha(neon.purple, 0.3)}`,
                fontFamily: `'Share Tech Mono', monospace`, fontSize: 11,
                lineHeight: 1.6, color: alpha(neon.text, 0.9),
                whiteSpace: wrap ? 'pre-wrap' : 'pre',
                wordBreak: wrap ? 'break-all' : 'normal',
              }}>{body}</Box>
            )}
          </>
        )}
      </Box>
    </Box>
  );
}

/**
 * The picture of the page, beside what it said.
 *
 * Collapsed to a strip rather than given a pane of its own: the
 * question it answers — "what IS this" — is usually settled in a
 * glance, and the request and response are what the rest of this
 * dialog exists for.
 *
 * The date is shown next to the image and not in a tooltip. A
 * screenshot carries no evidence of its own age, so one presented
 * without a date reads as current, and a page photographed three
 * weeks ago may have been rebuilt twice since.
 *
 * **Not the same thing as the AS DRAWN pane**, which is beside the
 * response and is easy to mistake for it. That one renders the bytes
 * already captured, offline, with nothing fetched and nothing
 * executed — it is a reading of the capture. This one is a
 * photograph taken by a real browser standing inside the engagement:
 * it ran the page's scripts, loaded its stylesheets and images, and
 * saw what a visitor on the client's network sees. An application
 * that draws itself entirely in JavaScript is a blank frame in the
 * first and a working screen in the second, and only the second can
 * say what the page looks like when a URL has no captured body at
 * all.
 */
function Shot({ shot }: { shot: WebShot }) {
  const [open, setOpen] = useState(true)
  const when = shot.captured_at
    ? new Date(shot.captured_at).toLocaleString()
    : 'date unknown'
  // `final_url` is only worth the line when it is not where we aimed.
  const moved = shot.final_url && shot.final_url !== shot.url

  return (
    <Box sx={{
      border: `1px solid ${alpha(neon.purple, 0.35)}`, borderRadius: 1,
      background: alpha(neon.bgDeep, 0.55), overflow: 'hidden',
    }}>
      <Stack direction="row" spacing={1} sx={{
        alignItems: 'center', px: 1.2, py: 0.6,
        borderBottom: `1px solid ${alpha(neon.purple, 0.3)}`,
        background: alpha(neon.purple, 0.08), cursor: 'pointer',
      }} onClick={() => setOpen(!open)}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
          letterSpacing: '0.16em', color: neon.purple,
          textShadow: glow(neon.purple, 0.4),
        }}>SCREENSHOT</Typography>
        <Typography sx={{ fontSize: 10.5, color: alpha(neon.muted, 0.9) }}>
          {when}
          {shot.width && shot.height ? ` · ${shot.width}×${shot.height}` : ''}
          {shot.bytes ? ` · ${(shot.bytes / 1024).toFixed(0)} KB` : ''}
          {shot.sources ? ` · ${shot.sources}` : ''}
        </Typography>
        <Box sx={{ flex: 1 }} />
        <Typography sx={{ fontSize: 10.5, color: neon.purple }}>
          {open ? 'hide' : 'show'}
        </Typography>
      </Stack>
      {open && (
        <Box sx={{ p: 1.2 }}>
          {moved && (
            <Typography sx={{
              fontSize: 10.5, color: neon.yellow, mb: 0.8,
              wordBreak: 'break-all',
            }}>
              the browser ended up at {shot.final_url}
            </Typography>
          )}
          {/* Served as bytes from its own endpoint, with the session
              cookie the page already has. Opening it in a tab is the
              full-size view; there is no lightbox to get wrong. */}
          <Box component="a" href={screenshotUrl(shot.id)}
            target="_blank" rel="noopener noreferrer"
            sx={{ display: 'block', lineHeight: 0 }}>
            <Box component="img" src={screenshotUrl(shot.id)}
              alt={`Screenshot of ${shot.url}`}
              sx={{
                display: 'block', maxWidth: '100%', maxHeight: '36vh',
                objectFit: 'contain', objectPosition: 'top',
                border: `1px solid ${alpha(neon.purple, 0.25)}`,
                borderRadius: 0.5, background: '#fff',
              }} />
          </Box>
        </Box>
      )}
    </Box>
  )
}

/** What the probe learned about this exchange, as small labels. Renders
 *  nothing when none of it is present. */
function PacketFactsStrip({ url, response, extra }: {
  url: string; response: string | null; extra?: Record<string, unknown>
}) {
  const f = packetFacts(url, response, extra)
  const chip = (key: string, label: string, color: string = neon.purple, title?: string) => (
    <Tooltip key={key} title={title ?? ''}>
      <Chip size="small" label={label} sx={{
        height: 18, fontSize: 10, maxWidth: 360, bgcolor: alpha(color, 0.14), color,
        border: `1px solid ${alpha(color, 0.45)}` }} />
    </Tooltip>
  )
  const chips = [
    f.webserver && chip('srv', `server ${f.webserver}`),
    f.contentLength && chip('len', f.contentLength, neon.cyan, 'Content-Length'),
    f.chain.length > 0 && chip('chain', `redirects ${f.chain.join(' → ')}`, neon.yellow),
    f.http2 && chip('h2', 'HTTP/2', neon.green),
    f.websocket && chip('ws', 'WebSocket', neon.green),
    f.favicon && chip('fav', `favicon ${f.favicon}`, neon.purple, 'Favicon hash'),
    ...f.cpe.map((c) => chip(`cpe:${c}`, c, neon.cyan)),
    ...f.bodyFqdn.slice(0, 8).map((n) => chip(`fq:${n}`, n, neon.muted, 'Named in the body')),
    f.bodyFqdn.length > 8 && chip('fqmore', `+${f.bodyFqdn.length - 8} names`, neon.muted),
  ].filter(Boolean)
  if (!chips.length && !f.finalUrl) return null
  return (
    <Stack direction="row" spacing={0.6} useFlexGap sx={{
      alignItems: 'center', flexWrap: 'wrap', mt: 0.8 }}>
      {f.finalUrl && (
        <Typography sx={{ fontSize: 11, color: neon.muted, wordBreak: 'break-all' }}>
          final URL <Box component="span" sx={{ color: neon.yellow }}>{f.finalUrl}</Box>
        </Typography>
      )}
      {chips}
    </Stack>
  )
}

export function PacketModal({ id, onClose, onReplay }: {
  id: number
  onClose: () => void
  /** Hand this exchange to the editor. Reaching the editor used to
   *  mean closing this, finding the row again and using its context
   *  menu — which is a lot of steps between reading a response and
   *  the thought it just gave you. */
  onReplay?: (id: number) => void
}) {
  const [wrap, setWrap] = useState(true)
  // Which exchange is on screen. Starts as the one that was opened
  // and MOVES when a resend produces a new row, so the response and
  // the rendering below are the answer to what was just sent rather
  // than to what was there before.
  const [showing, setShowing] = useState(id)
  const [draft, setDraft] = useState<string | null>(null)
  const [sent, setSent] = useState<
    { ms: number; code: number | null; via: string } | null>(null)
  // The task a ghost is carrying. The packet does not leave from the
  // Oddjob server — it leaves from an agent inside the client's
  // estate, so pressing Send queues work rather than completing it.
  const [task, setTask] = useState<ReplayResult | null>(null)
  const qc = useQueryClient()

  const { data, isLoading, error } = useQuery({
    queryKey: ['packet', showing],
    queryFn: () => api.packet(showing),
  })

  const send = useMutation({
    mutationFn: (raw: string) => api.replay(showing, raw),
    onSuccess: (r) => { setSent(null); setTask(r) },
  })

  const progress = useQuery({
    queryKey: ['replay', task?.task_id],
    queryFn: () => api.replayStatus(task!.task_id),
    enabled: task != null,
    refetchInterval: (q) => {
      const s = q.state.data?.state
      return s === 'done' || s === 'failed' || s === 'cancelled' ? false : 1500
    },
  })

  // A NEW row, which is the point: the original and the edit sit side
  // by side under the same URL and neither is overwritten. The modal
  // follows the new one so the pane on the right is showing what came
  // back, not what used to.
  const landed = progress.data
  const landedId = landed?.web?.id
  useEffect(() => {
    if (landed == null || landedId == null) return
    setSent({ ms: landed.elapsed_ms, code: landed.status_code,
              via: landed.agent })
    setDraft(null)
    setTask(null)
    setShowing(landedId)
    void qc.invalidateQueries({ queryKey: ['web'] })
    // `landed` is the whole object and changes identity on every
    // poll; keying on the row id is what makes this fire once.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [landedId, qc])

  // Waiting on a ghost counts as busy: the editor stays locked, so a
  // second Send cannot put a second request at the client while the
  // first is still in flight.
  const waiting = send.isPending
    || (task != null && !['failed', 'cancelled'].includes(
      progress.data?.state ?? 'queued'))

  // The draft is seeded from whatever is on screen, so editing after
  // a resend starts from the request that was actually sent rather
  // than from the one the modal was opened on.
  const editing = draft !== null
  const startEditing = () => setDraft(data?.request ?? '')

  return (
    <Dialog open onClose={onClose} maxWidth={false} fullWidth
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.cyan, 0.45)}`,
        boxShadow: `0 0 44px ${alpha(neon.cyan, 0.2)}`,
        // Three panes now, not two. 1500 was comfortable for request
        // and response and leaves the rendering a letterbox.
        width: '97vw', maxWidth: 2000, height: '90vh',
      } } }}>
      <DialogTitle sx={{
        py: 1.2, borderBottom: `1px solid ${alpha(neon.cyan, 0.28)}`,
      }}>
        <Stack
          direction="row"
          spacing={1}
          useFlexGap
          sx={{
            alignItems: "center",
            flexWrap: "wrap"
          }}>
          {data?.method && (
            <Chip size="small" label={data.method} sx={{
              height: 21, fontSize: 11, fontWeight: 700, letterSpacing: '0.06em',
              bgcolor: alpha(neon.pink, 0.16), color: neon.pink,
              border: `1px solid ${alpha(neon.pink, 0.5)}` }} />
          )}
          {data?.status_code != null && (
            <Chip size="small" label={data.status_code} sx={{
              height: 21, fontSize: 11, fontWeight: 700,
              bgcolor: alpha(STATUS_COLOR(data.status_code), 0.16),
              color: STATUS_COLOR(data.status_code),
              border: `1px solid ${alpha(STATUS_COLOR(data.status_code), 0.5)}` }} />
          )}
          <Typography sx={{
            fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5,
            color: neon.cyan, wordBreak: 'break-all', flex: 1, minWidth: 0,
          }}>{data?.url ?? '…'}</Typography>
          {data?.url && (
            <Tooltip title="Open in a new tab">
              {/* noreferrer: an engagement URL must not leak this app's
                  address to the target in a Referer header. */}
              <IconButton size="small" component="a" href={data.url}
                target="_blank" rel="noopener noreferrer"
                sx={{ color: neon.muted, '&:hover': { color: neon.cyan } }}>
                <LaunchIcon sx={{ fontSize: 16 }} />
              </IconButton>
            </Tooltip>
          )}
          {data?.request && !editing && (
            <Tooltip title="Edit this request and send it again, here.
                            The original is kept; sending files the
                            answer as a new exchange beside it and
                            this modal follows it.">
              <Button size="small" variant="outlined"
                startIcon={<SendIcon sx={{ fontSize: 15 }} />}
                onClick={startEditing}
                sx={{ fontSize: 11, py: 0.1, color: neon.pink,
                      borderColor: alpha(neon.pink, 0.5),
                      '&:hover': { borderColor: neon.pink } }}>
                Edit &amp; resend
              </Button>
            </Tooltip>
          )}
          {editing && (
            <Stack direction="row" spacing={0.8} sx={{ alignItems: 'center' }}>
              <Button size="small" variant="contained" disabled={waiting}
                startIcon={waiting
                  ? <CircularProgress size={12} />
                  : <SendIcon sx={{ fontSize: 15 }} />}
                onClick={() => send.mutate(draft ?? '')}
                sx={{ fontSize: 11, py: 0.1 }}>
                Send
              </Button>
              <Button size="small" onClick={() => setDraft(null)}
                disabled={waiting}
                sx={{ fontSize: 11, py: 0.1, color: neon.muted }}>
                Cancel
              </Button>
            </Stack>
          )}
          {/* Kept so the fuller editor is still reachable — it has
              the redirect and TLS switches this does not. */}
          {onReplay && data?.request && !editing && (
            <Tooltip title="Open the full editor, with the redirect and
                            certificate options.">
              <IconButton size="small" onClick={() => onReplay(showing)}
                sx={{ color: neon.muted, '&:hover': { color: neon.pink } }}>
                <LaunchIcon sx={{ fontSize: 15, transform: 'rotate(90deg)' }} />
              </IconButton>
            </Tooltip>
          )}
          <Tooltip title={wrap ? 'Stop wrapping lines' : 'Wrap long lines'}>
            <IconButton size="small" onClick={() => setWrap(!wrap)}
              sx={{ color: wrap ? neon.cyan : neon.muted }}>
              <WrapIcon sx={{ fontSize: 17 }} />
            </IconButton>
          </Tooltip>
          <IconButton size="small" onClick={onClose} sx={{ color: neon.muted }}>
            <CloseIcon sx={{ fontSize: 17 }} />
          </IconButton>
        </Stack>
        {data && <PacketFactsStrip url={data.url} response={data.response}
                                   extra={data.extra} />}
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 1.2, pt: 2 }}>
        {isLoading && (
          <Box sx={{ display: 'grid', placeItems: 'center', flex: 1 }}>
            <CircularProgress sx={{ color: neon.cyan }} />
          </Box>
        )}
        {error && (
          <Alert severity="error" variant="outlined" sx={{ fontSize: 12.5 }}>
            {(error as Error).message}
          </Alert>
        )}
        {data && (
          <>
            {data.truncated && (
              <Alert severity="info" variant="outlined" sx={{ fontSize: 11.5, py: 0.3 }}>
                Captured up to a size limit on import — this is the start of
                the exchange, not all of it.
              </Alert>
            )}
            {(data.request || data.response) && (
              <Alert severity="warning" variant="outlined" sx={{ fontSize: 11.5, py: 0.3 }}>
                A captured exchange routinely contains session cookies and
                bearer tokens. Treat this pane as credential material.
              </Alert>
            )}
            {/* A page photographed in a browser, where one has been.
                Above the exchange because it answers "what is this"
                faster than any amount of reading. */}
            {data.screenshot && <Shot shot={data.screenshot} />}
            {/* Side by side, because the point is comparing them. */}
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.2}
                   sx={{ flex: 1, minHeight: 0 }}>
              {editing ? (
                <EditablePane value={draft ?? ''} onChange={setDraft}
                  error={send.error as Error | null} />
              ) : (
                <Pane title="REQUEST" color={neon.pink} raw={data.request}
                  wrap={wrap} />
              )}
              <Pane title="RESPONSE" color={neon.green} raw={data.response} wrap={wrap} />
              {/* Far right, and for every packet that has a body —
                  no button, nothing to ask for. The rendering IS the
                  screenshot: it is produced from the bytes already
                  stored, so there is nothing to generate in advance
                  and nothing that can go stale against the capture
                  it belongs to. */}
              <Rendered raw={data.response} />
            </Stack>
            {/* What the send actually did. Said as a fact with a
                number on it: "sent" with no status is indistinguishable
                from "the button worked". */}
            {/* Queued is not sent, and saying so is the honest
                answer: the packet leaves from a ghost inside the
                client's estate, on that agent's next heartbeat. It
                names which ghost, because the egress address the
                request leaves from is part of the result. */}
            {task && !sent && (
              <Alert severity="info" variant="outlined"
                icon={<CircularProgress size={13} thickness={6} />}
                sx={{ fontSize: 11.5, py: 0.3 }}>
                {progress.data?.note ?? task.note}
              </Alert>
            )}
            {progress.data?.state === 'failed' && (
              <Alert severity="error" variant="outlined"
                sx={{ fontSize: 11.5, py: 0.3 }}>
                {progress.data.error
                  ?? `${progress.data.agent} could not carry it out`}
              </Alert>
            )}
            {sent && (
              <Alert severity={sent.code && sent.code < 400 ? 'success' : 'warning'}
                variant="outlined" sx={{ fontSize: 11.5, py: 0.3 }}>
                Sent from {sent.via} — {sent.code ?? 'no status'} in {sent.ms} ms.
                Saved as a new exchange beside the original, which is
                unchanged; this modal is now showing the new one.
              </Alert>
            )}
            {(data.sources || data.notes) && (
              <Stack direction="row" spacing={1} useFlexGap sx={{
                flexWrap: "wrap"
              }}>
                {data.sources && (
                  <Typography sx={{ fontSize: 10.5, color: alpha(neon.muted, 0.9) }}>
                    found by {data.sources}
                  </Typography>
                )}
                {data.notes && (
                  <Typography sx={{ fontSize: 10.5, color: neon.purple }}>
                    {data.notes}
                  </Typography>
                )}
              </Stack>
            )}
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
