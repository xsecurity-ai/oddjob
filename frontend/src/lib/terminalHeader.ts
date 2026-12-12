/**
 * What the live-terminal header should say.
 *
 * Two different things are "connected" at a terminal and only one of
 * them means a keystroke reaches a shell. The websocket from this
 * browser to Oddjob opens for a pending or already-closed session just
 * the same, because the socket reaches the SERVER, not the far end: a
 * pending session has no PTY yet, a closed one has none any more. A
 * keystroke only lands when the session is `open` AND the Ghost is
 * holding its end (`connected`).
 *
 * So the chip goes green, and the "keystrokes go straight through"
 * caption appears, only when both are true. A pending session whose
 * header read "connected / keystrokes go straight through" while its
 * body said there was nothing to type at was the contradiction this
 * resolves.
 */

/** This browser's websocket to Oddjob, which is not the session. */
export type TerminalSocket = 'connecting' | 'live' | 'closed'

export interface TerminalBadge {
  /** Chip text. */
  label: string
  /** Chip is green — the session is typable right now. */
  ok: boolean
  /** Show the "keystrokes go straight through" caption. */
  canType: boolean
}

export function terminalBadge(
  sessionState: string, sessionConnected: boolean, ws: TerminalSocket,
): TerminalBadge {
  const live = sessionState === 'open' && sessionConnected
  if (live && ws === 'live')
    return { label: 'connected', ok: true, canType: true }
  // Not typable — never green, and say which half is missing. A pending
  // session is waiting on the Ghost to open it; an open one whose socket
  // is still coming up or has dropped is waiting on this browser.
  const label =
    sessionState === 'pending' ? 'waiting for the ghost…'
    : !live ? 'disconnected'
    : ws === 'connecting' ? 'connecting…'
    : 'reconnecting…'
  return { label, ok: false, canType: false }
}
