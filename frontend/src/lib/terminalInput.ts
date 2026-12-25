/** Xterm cell dimensions for the authenticated PTY-resize HTTP request.
 * The terminal socket remains binary-only: this is never shell input. */
export function terminalResizeGrid(cols: number, rows: number): string {
  if (!Number.isSafeInteger(cols) || !Number.isSafeInteger(rows)
    || cols < 1 || rows < 1 || cols > 65535 || rows > 65535) {
    throw new Error('terminal rows and columns must be integers from 1 to 65535')
  }
  return `${cols}x${rows}`
}
