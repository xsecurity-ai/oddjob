export const built: RFB[] = []

export default class RFB {
  scaleViewport = false
  resizeSession = true
  focusOnClick = false
  viewOnly = true
  readonly listeners = new Map<string, (e: Event) => void>()
  readonly received: unknown[] = []

  constructor(_element: Element, readonly sock: WebSocket) {
    if (sock.readyState !== WebSocket.OPEN) throw new Error('RFB needs an open WebSocket')
    sock.onmessage = (event) => this.received.push(event.data)
    built.push(this)
  }
  addEventListener(type: string, listener: (e: Event) => void) { this.listeners.set(type, listener) }
  disconnect() { this.sock.close() }
  focus() {}
  fire(type: string, clean = true) {
    this.listeners.get(type)?.({ detail: { clean } } as CustomEvent)
  }
}
