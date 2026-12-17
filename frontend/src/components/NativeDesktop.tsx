import { useEffect, useRef, useState } from 'react'
import { Box, CircularProgress, Stack, Typography, alpha } from '@mui/material'
import type NoVncClient from '@novnc/novnc'

/** The browser on the Ghost, as a real remote screen.
 *
 *  # What this is, and what it is not
 *
 *  This is noVNC's `RFB` — the same viewer TigerVNC and Proxmox embed —
 *  drawing into a `<div>` we hand it. Clicks, the wheel and the keyboard
 *  go to the page because RFB sends them; there is no screenshot, no
 *  coordinate arithmetic and no "click to send a key" strip.
 *
 *  # The socket is ours, not RFB's
 *
 *  Authentication is Oddjob's: `desktop_ws_path` is opened here with the
 *  login cookie, and the first frame is `{t:'auth', token}`. The server
 *  answers `{t:'ready'}` and then sends nothing but binary RFB. So the
 *  WebSocket has to be handed to RFB already OPEN — `new RFB(target, url)`
 *  would open its own and the login cookie would not be on it.
 *
 *  RFB 1.7's constructor attaches a passed socket synchronously and, when
 *  it is already open, calls its own socket-open handler from there. So
 *  `new RFB(div, ws)` must happen INSIDE the `ready` handler, with
 *  `binaryType = 'arraybuffer'` set before it — and then no other message
 *  handler may be ours, or two readers would split the RFB stream.
 *
 *  The server sends `ready` and then the RFB banner with no gap, so the
 *  module must already be loaded when `ready` arrives. It is imported
 *  BEFORE the socket is opened (`mounted` below), never awaited inside the
 *  handler: an await there leaves a window with no reader, and a dropped
 *  banner is a dead viewer.
 *
 *  # This component is mounted for the whole life of the viewer
 *
 *  It mounts as soon as the operator opens the desktop — while it is
 *  connecting, and after it connects — and shows its own overlay until
 *  RFB says `connect`. That is deliberate: a parent that rendered it only
 *  once "connected" would have nothing to tell it it connected, which is
 *  a spinner that never ends. `rfb` is hidden with opacity rather than
 *  unmounted so RFB's canvas keeps its size and does not remount.
 *
 *  # Nothing is disabled to make this work
 *
 *  noVNC wants a secure context and logs a warning on plain HTTP. We do
 *  not reach into the browser to silence that, and we do not relax TLS on
 *  the page: the RFB handshake is `None` because the tunnel is already the
 *  authenticated one, and the operator is told once, plainly, that a
 *  plain-HTTP page is readable on the network (`viewerWarning`).
 *
 *  # Size and input
 *
 *  `scaleViewport` fits the remote screen into the panel. `resizeSession`
 *  stays false: resizing the remote X session as the dialog is dragged
 *  rearranges the application under the operator mid-signup, and the
 *  recording then says the page was laid out differently from how it was.
 *  Focus moves to the canvas on click so the keyboard goes to the remote
 *  desktop. RFB captures Escape itself once it has focus — the dialog must
 *  not close on Escape while a recording is open, or an application's
 *  own Escape handler would be replaced by "cancel the recording".
 */
export function NativeDesktop(props: {
  /** `desktop_ws_path` from POST /record. */
  wsPath: string
  /** The job's owner token — sent in the first frame, never in the URL. */
  token: string
  /** The socket or the viewer went away. The dialog keeps the control
   *  socket; this only says the picture is gone.
   *
   *  `rfb` is whether the RFB handshake had actually started — the one
   *  fact that decides whether a second viewer is possible at all. A
   *  refusal (`refused`, the server's own sentence) never had one. */
  onLost: (why: string, rfb: boolean, refused?: string) => void
  /** RFB got its display facts: the viewer is showing a screen, not
   *  merely connected. */
  onReady: () => void
}) {
  const { wsPath, token, onLost, onReady } = props
  // The callbacks live in refs, written from an effect rather than during
  // render — the parent re-renders on every trace frame, and a new
  // identity for either handler must not re-run the effect below.
  const lost = useRef(onLost)
  const ready = useRef(onReady)
  useEffect(() => { lost.current = onLost; ready.current = onReady },
    [onLost, onReady])
  const host = useRef<HTMLDivElement | null>(null)
  const rfb = useRef<NoVncClient | null>(null)
  const [mounted, setMounted] = useState(false)
  const [why, setWhy] = useState<string | null>(null)

  useEffect(() => {
    const el = host.current
    if (!el) return
    setWhy(null)
    setMounted(false)

    // One effect, one lifecycle: the module is loaded BEFORE a socket
    // exists, and the cleanup closes that socket and tells RFB to let go.
    // `dead` is set by the cleanup, so an import that lands after the
    // dialog closed opens nothing.
    let dead = false
    let ws: WebSocket | null = null
    let handed = false
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'

    void (async () => {
      // noVNC is ~200 KB of decoders, ciphers and keyboard tables that
      // touch browser globals as they evaluate, so this module must not be
      // imported eagerly — the Vite build makes it its own chunk.
      //
      // Loaded here, BEFORE the socket is opened. See the module note: the
      // server's RFB banner follows `ready` immediately, and the class has
      // to be in hand when that handler runs.
      let RFB: typeof NoVncClient
      try {
        RFB = (await import('@novnc/novnc')).default
      } catch (err) {
        if (dead) return
        setWhy(`the viewer could not be loaded: ${String(err)}`)
        lost.current(`The browser view could not be loaded: ${String(err)}`, false)
        return
      }
      if (dead) return

      const sock = new WebSocket(`${proto}//${window.location.host}${wsPath}`)
      // RFB reads `e.data` as an ArrayBuffer from the moment it is
      // attached, and it is attached with `binaryType = 'arraybuffer'`.
      sock.binaryType = 'arraybuffer'
      ws = sock

      sock.onopen = () => {
        // The one JSON frame this side ever sends. No token in the URL: a
        // query string is written to proxy logs and browser history.
        sock.send(JSON.stringify({ t: 'auth', token }))
      }
      sock.onmessage = (ev) => {
        if (handed) return
        if (typeof ev.data !== 'string') {
          // Binary before `ready` is a protocol error, not a frame to
          // skip: there is nowhere to put it, and guessing would
          // desynchronise the RFB stream.
          setWhy('the desktop sent picture data before it was ready')
          try { sock.close() } catch { /* already gone */ }
          return
        }
        let m: { t?: string; detail?: string }
        try { m = JSON.parse(ev.data) } catch { return }
        if (m.t === 'ready') {
          handed = true
          // Hand the OPEN socket over. From here every message is RFB's.
          sock.onmessage = null
          try {
            // Synchronous: the class is loaded, the socket is open, and
            // RFB attaches to it inside this constructor.
            const view: NoVncClient = new RFB(el, sock, { shared: true })
            view.scaleViewport = true
            view.resizeSession = false
            view.focusOnClick = true
            view.viewOnly = false
            view.addEventListener('connect', () => {
              setMounted(true)
              ready.current()
            })
            view.addEventListener('disconnect', (e: Event) => {
              if (dead) return
              setMounted(false)
              const clean = (e as CustomEvent<{ clean?: boolean }>).detail?.clean
              setWhy(clean === false
                ? 'the desktop connection failed'
                : 'the desktop connection closed')
              // RFB ran: this session cannot be resumed. The dialog says
              // so; do not offer a reopen that would be refused.
              lost.current(clean === false
                ? 'The browser view disconnected.'
                : 'The browser view closed.', true)
            })
            rfb.current = view
          } catch (err) {
            if (dead) return
            // Constructing RFB failed, so the handshake may or may not have
            // started; treat it as started, because a second viewer that
            // half-ran is exactly what the server refuses.
            setWhy(`the viewer could not start: ${String(err)}`)
            lost.current(`The browser view could not start: ${String(err)}`, true)
          }
          return
        }
        if (m.t === 'error') {
          const said = String(m.detail ?? 'the desktop was refused')
          setWhy(said)
          lost.current(said, true, said)
          try { sock.close(1008) } catch { /* already gone */ }
        }
      }
      sock.onerror = () => {
        if (dead || handed) return
        setWhy('the desktop socket failed to connect')
        lost.current('The browser view could not connect.', false)
      }
      sock.onclose = (ev) => {
        if (dead || handed) return
        // Refusals close with 1008 and a sentence, which is worth showing.
        // A 1008 close with a sentence is the server refusing, and a
        // refusal means the handshake never ran.
        setWhy(ev.reason || 'the desktop connection closed')
        lost.current(ev.reason || 'The browser view closed before it was ready.',
          ev.code === 1008, ev.reason || undefined)
      }
    })()

    return () => {
      dead = true
      try { rfb.current?.disconnect() } catch { /* already gone */ }
      rfb.current = null
      try { ws?.close() } catch { /* already gone */ }
      // RFB removes its own screen on disconnect, but a failed construct
      // can leave a partial one behind. Clear the host so a retry starts
      // from an empty element rather than two stacked canvases.
      el.replaceChildren()
    }
  }, [wsPath, token])

  return (
    <Box sx={{ position: 'relative', flex: 1, minHeight: 0, display: 'flex',
               flexDirection: 'column', bgcolor: 'black', borderRadius: 1,
               overflow: 'hidden' }}>
      <Box
        ref={host}
        onMouseDown={() => { try { rfb.current?.focus() } catch { /* gone */ } }}
        sx={{
          flex: 1, minHeight: 0, display: 'flex',
          // Hidden, not unmounted, until RFB connects: unmounting would
          // give the canvas back and the viewer would be rebuilt on the
          // next render -- a reload of the remote screen mid-signup.
          opacity: mounted ? 1 : 0,
          // RFB makes a flex screen with an auto-margined canvas; this is
          // the box it scales inside. Without the definite height it sizes
          // to the canvas and the panel grows past its dialog.
          height: '100%', '& > div': { flex: 1, minHeight: 0 },
        }}
      />
      {!mounted && (
        <Stack sx={{
          position: 'absolute', inset: 0, alignItems: 'center',
          justifyContent: 'center', gap: 1, p: 2, textAlign: 'center',
          bgcolor: why ? alpha('#000', 0.86) : alpha('#000', 0.5),
        }}>
          {!why && <CircularProgress size={18} />}
          <Typography sx={{ color: 'grey.300', fontSize: 12.5 }}>
            {why ?? 'Connecting to the browser’s screen…'}
          </Typography>
        </Stack>
      )}
    </Box>
  )
}
