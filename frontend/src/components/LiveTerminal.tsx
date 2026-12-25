/**
 * A real terminal on a live shell: full-screen applications, colors,
 * keystrokes, and kernel PTY dimensions, not a line-oriented console.
 *
 * The transcript remains the engagement record. This is the working screen,
 * and can reconnect to the same session without replaying the transcript
 * over itself on every network retry. Settled dimensions go over an HTTP
 * control route; the terminal socket remains raw binary. TIOCSWINSZ then
 * reaches the foreground program on the Ghost, so vim uses the right size.
 */
import { useEffect, useRef, useState } from 'react'
import {
  Alert, Box, Chip, IconButton, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import ContentPasteIcon from '@mui/icons-material/ContentPaste'
import { FitAddon } from '@xterm/addon-fit'
import { Terminal as XTerm } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { api, type C2Session } from '../lib/api'
import { terminalBadge, type TerminalSocket } from '../lib/terminalHeader'
import { terminalResizeGrid } from '../lib/terminalInput'
import { neon } from '../theme'

type State = TerminalSocket

export function LiveTerminal({ project, session }: {
  project: string
  session: C2Session
}) {
  const host = useRef<HTMLDivElement | null>(null)
  const latest = useRef(session)
  const [remote, setRemote] = useState(session)
  useEffect(() => { latest.current = session; setRemote(session) }, [session])
  const [state, setState] = useState<State>('connecting')
  const [why, setWhy] = useState<string | null>(null)
  const [canChoose, setCanChoose] = useState(false)
  const [selected, setSelected] = useState(false)
  const [displaySize, setDisplaySize] = useState({ cols: 80, rows: 24 })
  const copyAction = useRef<(() => void) | null>(null)
  const pasteAction = useRef<(() => void) | null>(null)

  useEffect(() => {
    if (!host.current) return
    const term = new XTerm({
      // A bare reverse shell emits LF, not the CRLF a real PTY sends.
      convertEol: true,
      cursorBlink: true,
      fontFamily: "'Share Tech Mono', ui-monospace, monospace",
      fontSize: 12.5,
      allowTransparency: true,
      scrollback: 10000,
      rightClickSelectsWord: true,
      theme: {
        background: '#00000059', foreground: neon.text, cursor: neon.cyan,
        selectionBackground: alpha(neon.cyan, 0.28),
        brightBlue: neon.cyan, brightGreen: neon.green,
      },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(host.current)
    // The defaults are only for the first paint: ResizeObserver settles the
    // true pane size, including after fullscreen or a column collapsing.
    fit.fit()
    setDisplaySize({ cols: term.cols, rows: term.rows })
    const selection = term.onSelectionChange(() => setSelected(!!term.getSelection()))
    const resized = term.onResize(({ cols, rows }) => setDisplaySize({ cols, rows }))

    let dead = false
    let replayed = false
    const waiting: Array<{ bytes?: Uint8Array; text?: string }> = []
    const write = term.write.bind(term)
    const output = (data: Uint8Array | string) => {
      if (replayed) write(data)
      else waiting.push(typeof data === 'string' ? { text: data } : { bytes: data })
    }
    const refresh = () => {
      void api.c2SessionMeta(project, session.id)
        .then(s => { if (!dead) { latest.current = s; setRemote(s) } })
        .catch(() => { /* current facts remain; a socket retry refreshes again */ })
    }
    const poll = window.setInterval(refresh, 3000)
    let socket: WebSocket | null = null
    let retry: number | null = null
    const encoder = new TextEncoder()
    const url = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}`
      + `//${window.location.host}/api/c2/sessions/${session.id}`
      + `/ws?project=${encodeURIComponent(project)}`
    const kind = latest.current.kind
    const sendInput = (data: string): boolean => {
      const s = latest.current
      if (socket?.readyState !== WebSocket.OPEN
        || !s.connected || s.state !== 'open') return false
      socket.send(encoder.encode(data))
      return true
    }

    // Coalesce a ResizeObserver burst into the last dimensions, rather than
    // sending a stream of SIGWINCHs while someone is dragging the pane.
    let resizeFrame: number | null = null
    let lastSent = ''
    let lastSizeFailed = false
    let resizeTimer: number | null = null
    const sendSize = (force = false) => {
      if (dead || (kind !== 'host' && kind !== 'jail')) return
      const dimensions = terminalResizeGrid(term.cols, term.rows)
      if (!force && dimensions === lastSent && !lastSizeFailed) return
      lastSizeFailed = false
      lastSent = dimensions
      const rows = term.rows, cols = term.cols
      void api.c2Resize(project, session.id, rows, cols).catch(() => {
        // The request may legitimately overlap a pending PTY opening. Retry
        // idempotently, even if the window never changes size again.
        if (dead) return
        lastSizeFailed = true
        if (resizeTimer !== null) window.clearTimeout(resizeTimer)
        resizeTimer = window.setTimeout(() => {
          resizeTimer = null
          sendSize(true)
        }, 1000)
      })
    }
    const paintSize = () => {
      resizeFrame = null
      if (dead) return
      try { fit.fit() } catch { return }
      // Fit immediately, then wait for the drag to settle before SIGWINCH.
      if (resizeTimer !== null) window.clearTimeout(resizeTimer)
      resizeTimer = window.setTimeout(() => {
        resizeTimer = null
        sendSize()
      }, 150)
    }
    const scheduleFit = () => {
      if (dead || resizeFrame !== null) return
      resizeFrame = window.requestAnimationFrame(paintSize)
    }
    const windowResize = () => scheduleFit()
    window.addEventListener('resize', windowResize)
    const ro = new ResizeObserver(scheduleFit)
    ro.observe(host.current)
    scheduleFit()

    const connect = () => {
      if (dead) return
      const ws = new WebSocket(url)
      socket = ws
      ws.binaryType = 'arraybuffer'
      ws.onopen = () => {
        if (dead || socket !== ws) return
        setState('live')
        lastSent = ''
        setCanChoose(true)
        refresh()
        // A reconnect also sends the size to an already-running PTY.
        sendSize(true)
        term.focus()
      }
      ws.onmessage = (e) => {
        if (dead || socket !== ws) return
        if (e.data instanceof ArrayBuffer) output(new Uint8Array(e.data))
        else if (typeof e.data === 'string') output(e.data)
      }
      ws.onerror = () => { /* onclose owns the retry and its indication */ }
      ws.onclose = (e) => {
        if (dead || socket !== ws) return
        socket = null
        // 1008 is an auth/authorization refusal: retrying it cannot help.
        if (e.code === 1008) {
          setState('closed')
          setWhy(e.reason || 'the server refused this terminal')
          return
        }
        setState('connecting')
        // Back off, but keep retrying: the same live PTY may still exist on
        // the Ghost after a browser-side network interruption.
        if (retry !== null) window.clearTimeout(retry)
        retry = window.setTimeout(connect, 2000)
      }
    }
    connect()

    const typed = term.onData((data) => {
      // Do not silently discard characters while the socket is reconnecting.
      if (!sendInput(data)) setWhy('The shell is not connected; nothing was sent. Wait for Connected before typing.')
      else setWhy(null)
    })

    void api.c2Transcript(project, session.id)
      .then((rows) => {
        if (dead) return
        for (const r of rows) if (r.output) term.write(r.output)
        // Do not inject a separator: a full-screen application owns its
        // alternate buffer and will redraw over it. The transcript holds
        // the boundary and the authoritative action/output pairing.
      })
      .catch(() => {
        if (!dead) term.write('\u001b[2m[oddjob] history unavailable; live output follows\u001b[0m\r\n')
      })
      .then(() => {
        if (dead) return
        replayed = true
        for (const item of waiting) {
          if (item.bytes) write(item.bytes)
          else if (item.text !== undefined) write(item.text)
        }
        waiting.length = 0
        scheduleFit()
      })

    // Clipboard buttons work even in browsers without a native xterm context
    // menu. Clipboard is HTTPS/loopback only; native browser chords still work.
    const copy = () => {
      const text = term.getSelection()
      if (!text) return
      void navigator.clipboard.writeText(text)
        .then(() => setWhy(null))
        .catch(() => setWhy('clipboard write was refused; use your browser’s copy shortcut.'))
    }
    const paste = () => {
      void navigator.clipboard.readText()
        .then((text) => { if (!dead && text) { term.paste(text); setWhy(null) } })
        .catch(() => setWhy('clipboard read was refused; paste into the terminal with your browser’s shortcut.'))
    }
    copyAction.current = copy
    pasteAction.current = paste

    return () => {
      dead = true
      if (retry !== null) window.clearTimeout(retry)
      if (resizeFrame !== null) window.cancelAnimationFrame(resizeFrame)
      if (resizeTimer !== null) window.clearTimeout(resizeTimer)
      window.clearInterval(poll)
      ro.disconnect()
      window.removeEventListener('resize', windowResize)
      typed.dispose()
      selection.dispose()
      resized.dispose()
      copyAction.current = null
      pasteAction.current = null
      socket?.close(1000, 'terminal pane closed')
      term.dispose()
    }
  }, [project, session.id])

  const live = remote.state === 'open' && remote.connected
  const badge = terminalBadge(remote.state, remote.connected, state)
  const pty = remote.kind === 'host' || remote.kind === 'jail'

  return (
    <Stack sx={{ flex: 1, minWidth: 0, minHeight: 0 }}>
      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', px: 2, py: 1, flexWrap: 'wrap',
          borderBottom: `1px solid ${alpha(neon.purple, 0.2)}` }}>
        <Typography sx={{ fontSize: 11, color: neon.muted }}>
          {pty ? 'interactive PTY' : 'reverse-shell console'}
        </Typography>
        <Chip size="small" label={badge.label}
          sx={{ height: 17, fontSize: 9.5,
            color: badge.ok ? neon.green : neon.yellow,
            border: `1px solid ${alpha(badge.ok ? neon.green : neon.yellow, 0.45)}` }} />
        {pty && <Typography sx={{ fontSize: 10, color: neon.muted }}>
          {displaySize.cols}×{displaySize.rows}
        </Typography>}
        <Box sx={{ flex: 1 }} />
        <Tooltip title="Copy selection">
          <span><IconButton size="small" aria-label="copy terminal selection"
            disabled={!selected} onClick={() => copyAction.current?.()}
            sx={{ p: 0.4, color: neon.cyan }}>
            <ContentCopyIcon sx={{ fontSize: 15 }} />
          </IconButton></span>
        </Tooltip>
        <Tooltip title="Paste clipboard into the shell">
          <span><IconButton size="small" aria-label="paste into terminal"
            disabled={!badge.canType || !canChoose} onClick={() => pasteAction.current?.()}
            sx={{ p: 0.4, color: neon.cyan }}>
            <ContentPasteIcon sx={{ fontSize: 15 }} />
          </IconButton></span>
        </Tooltip>
        {badge.canType && <Typography sx={{ fontSize: 10, color: neon.muted }}>
          keystrokes go straight through — Ctrl-C works
        </Typography>}
      </Stack>
      {!live && <Alert severity="info" variant="outlined" sx={{ m: 1.5, mb: 0, fontSize: 11.5 }}>
        This session is {remote.state}{remote.state === 'open' ? ' but not reachable from here' : ''}.
        What was done on it is in the Transcript tab; there is nothing to type at.
      </Alert>}
      {why && <Alert severity="warning" variant="outlined" sx={{ m: 1.5, mb: 0, fontSize: 11.5 }}>{why}</Alert>}
      <Box ref={host} sx={{ flex: 1, minHeight: 0, m: 1.5, p: 1,
        border: `1px solid ${alpha(neon.cyan, 0.22)}`, borderRadius: 1,
        bgcolor: alpha('#000', 0.35), '& .xterm': { height: '100%' } }} />
    </Stack>
  )
}
