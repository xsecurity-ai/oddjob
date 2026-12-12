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

export interface EndedBanner {
  /** What happened to the session. */
  lead: string
  /** Where its record is — or that there is none. */
  sub: string
}

/** The banner over a CLOSED session.
 *
 * A session that produced no exchange has no transcript, so it must not
 * be told "the transcript below is the record" — there is nothing
 * below. And one that never opened should say why rather than claim it
 * "ended", which implies it ran. `probeNote` is the server's reason for
 * closing it: an `idle:` prefix for the five-minute timeout (the shell
 * did open, nothing was typed), or a sentence like "the ghost did not
 * open this shell in time" for one that never came up at all.
 */
export function endedBanner(
  exchanges: number, probeNote: string | null,
): EndedBanner {
  const idle = probeNote?.startsWith('idle') ?? false
  const empty = exchanges === 0
  const lead =
    idle ? 'This terminal closed after 5 minutes idle.'
    : empty && probeNote ? asSentence(probeNote)
    : empty ? 'This terminal did not open.'
    : 'This session has ended.'
  const sub = empty ? 'Nothing was recorded.'
    : 'The transcript below is the record.'
  return { lead, sub }
}

/** A lowercase server note as a sentence: "the ghost did not open this
 *  shell in time" -> "The ghost did not open this shell in time." */
function asSentence(s: string): string {
  const t = s.trim()
  if (!t) return t
  const capped = t[0].toUpperCase() + t.slice(1)
  return /[.!?]$/.test(capped) ? capped : capped + '.'
}
