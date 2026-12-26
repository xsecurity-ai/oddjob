/**
 * The smallest DOM react-dom/client will run effects against, plus a fake
 * `WebSocket` whose frames the test sends by hand.
 *
 * Imported for its side effects, FIRST, by `recorder.behaviour.test.tsx`.
 * It is not jsdom: there is no layout, no real navigation, no third-party
 * selector engine, and `innerHTML` exists only so a test can read the
 * markup back. What it does provide is exactly what the recorder's
 * behaviour, and `lib/route.ts`, depend on —
 *
 *   - elements with attributes, class lists, children and `textContent`,
 *     so a test can find a button by its label and read what the panel says;
 *   - `addEventListener` / `dispatchEvent` with bubbling, so a click on a
 *     button reaches the handler React put on it;
 *   - `document.body`, `document.createElement`, `documentElement`,
 *     `defaultView`, which react-dom's root, its event system and MUI's
 *     portal all look for;
 *   - a `WebSocket` that records what was sent, is closed by the product,
 *     and lets the test deliver `ready`, binary frames and closes;
 *   - a `fetch` with relative URLs, answering the one route the dialog
 *     calls, so "Open browser" resolves without a network;
 *   - `location.pathname`/`search` fixed at `/` with no query, and a
 *     `history` whose `pushState`/`replaceState` do nothing, so a
 *     component that reads or writes the route on mount (`useRouteParam`,
 *     `useOrdersDialog`, a plain `push`) does not crash for want of either
 *     -- there is still no real navigation to assert against here.
 *
 * React 19 keeps its host nodes inside its own tree and does not read them
 * back, so the shape React needs is narrow: a node with `childNodes`,
 * `appendChild`, `insertBefore`, `removeChild`, `setAttribute`,
 * `addEventListener` and `style`. Everything else exists because the
 * component or MUI touches it while rendering.
 *
 * Known and deliberate: hidden elements are INCLUDED in queries, as
 * `textContent` includes them in a browser. This DOM does not lay out, so
 * a control inside a collapsed panel is still found. Assertions here are
 * about behaviour — sockets, RFB construction, frames, state — not about
 * what a viewport would show.
 */

// --------------------------------------------------------------- elements
class FakeClassList {
  private set = new Set<string>()
  constructor(private el: FakeElement) {}
  add(...c: string[]) { c.forEach((x) => this.set.add(x)); this.sync() }
  remove(...c: string[]) { c.forEach((x) => this.set.delete(x)); this.sync() }
  contains(c: string) { return this.set.has(c) }
  toggle(c: string, force?: boolean) {
    const on = force ?? !this.set.has(c)
    if (on) this.set.add(c); else this.set.delete(c)
    this.sync()
    return on
  }
  /** Writes back through an internal setter, never `setAttribute`: that
   *  one parses `class` by calling `add`, which calls back here, which is
   *  a stack overflow rather than a class. */
  private sync() { this.el.setClassAttribute([...this.set].join(' ')) }
  get value() { return [...this.set].join(' ') }
}

class FakeNode {
  childNodes: FakeNode[] = []
  parentNode: FakeNode | null = null
  ownerDocument: FakeDocument | null = null

  appendChild(child: FakeNode): FakeNode {
    child.parentNode?.removeChild(child)
    child.parentNode = this
    this.childNodes.push(child)
    return child
  }
  insertBefore(child: FakeNode, before: FakeNode | null): FakeNode {
    child.parentNode?.removeChild(child)
    child.parentNode = this
    const at = before ? this.childNodes.indexOf(before) : -1
    if (at === -1) this.childNodes.push(child)
    else this.childNodes.splice(at, 0, child)
    return child
  }
  removeChild(child: FakeNode): FakeNode {
    const at = this.childNodes.indexOf(child)
    if (at >= 0) this.childNodes.splice(at, 1)
    child.parentNode = null
    return child
  }
  remove() { this.parentNode?.removeChild(this) }
  replaceChildren(...next: FakeNode[]) {
    for (const c of [...this.childNodes]) this.removeChild(c)
    for (const c of next) this.appendChild(c)
  }
  /** The element children only, which is what MUI's modal manager walks
   *  (`document.body.children`). A live getter, not a snapshot. */
  get children(): FakeElement[] {
    return this.childNodes.filter((c) => c instanceof FakeElement) as FakeElement[]
  }
  get childElementCount() { return this.children.length }
  get firstElementChild() { return this.children[0] ?? null }
  get firstChild() { return this.childNodes[0] ?? null }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] ?? null }
  get previousSibling() {
    const p = this.parentNode
    if (!p) return null
    const i = p.childNodes.indexOf(this)
    return i > 0 ? p.childNodes[i - 1] : null
  }
  get nextSibling() {
    const p = this.parentNode
    if (!p) return null
    return p.childNodes[p.childNodes.indexOf(this) + 1] ?? null
  }
  get isConnected() {
    let n: FakeNode | null = this
    while (n) { if (n === document.body) return true; n = n.parentNode }
    return false
  }
  contains(other: FakeNode | null): boolean {
    let n = other
    while (n) { if (n === this) return true; n = n.parentNode }
    return false
  }
  /** Document order, which is what MUI's roving tab index sorts a radio
   *  group by. "The nearest common ancestor's child list agrees", not the
   *  full DOM bitmask: nothing here needs the rest of it. */
  compareDocumentPosition(other: FakeNode): number {
    if (other === this) return 0
    const path = (n: FakeNode) => {
      const out: FakeNode[] = []
      let c: FakeNode | null = n
      while (c) { out.unshift(c); c = c.parentNode }
      return out
    }
    const a = path(this), b = path(other)
    let i = 0
    while (a[i] && a[i] === b[i]) i++
    if (!a[i]) return 4 | 16
    if (!b[i]) return 2 | 8
    const pa = a[i].parentNode as FakeElement
    return pa.children.indexOf(a[i] as FakeElement) < pa.children.indexOf(b[i] as FakeElement)
      ? 4 : 2
  }
  getElementsByTagName(tag: string): FakeElement[] {
    const want = tag.toUpperCase()
    const out: FakeElement[] = []
    const walk = (n: FakeNode) => {
      for (const c of n.childNodes) {
        if (c instanceof FakeElement) {
          if (want === '*' || c.tagName === want) out.push(c)
          walk(c)
        }
      }
    }
    walk(this)
    return out
  }
  get textContent(): string {
    return this.childNodes.map((c) => c.textContent).join('')
  }
  set textContent(v: string) {
    this.replaceChildren()
    if (v) this.appendChild(new FakeText(this.ownerDocument, v))
  }
}

class FakeText extends FakeNode {
  constructor(owner: FakeDocument | null, public data: string) {
    super(); this.ownerDocument = owner
  }
  get nodeType() { return 3 }
  get textContent() { return this.data }
  set textContent(v: string) { this.data = v }
  /** React UPDATES a text node by writing `nodeValue` — it does not
   *  replace the child. Without this, a re-render that changed a word (a
   *  status chip, a sentence) would keep the old text while React, and the
   *  component's state, had moved on. */
  get nodeValue() { return this.data }
  set nodeValue(v: string | null) { this.data = v ?? '' }
  get firstChild() { return null }
  get lastChild() { return null }
  get childNodes() { return [] }
  get innerHTML() { return this.data }
}

/** react-dom writes inline styles through `setProperty`, the same call a
 *  browser's CSSStyleDeclaration offers. Nothing reads them back. */
class FakeStyle {
  private props = new Map<string, string>()
  private camel(k: string) {
    return k.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())
  }
  setProperty(k: string, v: string) { this.props.set(this.camel(k), String(v)) }
  removeProperty(k: string) { this.props.delete(this.camel(k)) }
  getPropertyValue(k: string) { return this.props.get(this.camel(k)) ?? '' }
  set cssText(v: string) { void v }
  get cssText() { return '' }
  [k: string]: unknown
}

class FakeStyleSheet {
  cssRules: unknown[] = []
  insertRule() { return this.cssRules.push(1) - 1 }
  deleteRule() {}
}

let stores = 0

export class FakeElement extends FakeNode {
  nodeType = 1
  tagName: string
  nodeName: string
  style: FakeStyle
  private attrs = new Map<string, string>()
  classList: FakeClassList
  private listeners = new Map<string, { fn: (e: FakeEvent) => void; once: boolean }[]>()
  /** react-dom's focus bookkeeping reads this off the ROOT CONTAINER. */
  HTMLIFrameElement = class HTMLIFrameElement {}
  /** A CSSStyleSheet for a `<style>` element; Emotion inserts into it. */
  sheet: FakeStyleSheet | null = null
  // No `value` field here: a class field would shadow the accessor
  // `FakeInputElement` defines on its prototype, and the prototype setter
  // is what a test types through. `checked`/`disabled` stay plain fields.
  checked = false
  disabled = false
  tabIndex = -1
  /** A per-node key, for nothing external: it keeps two nodes from being
   *  confused by identity in the test's own bookkeeping. */
  private uid = ++stores

  constructor(owner: FakeDocument | null, tag: string) {
    super(); this.ownerDocument = owner
    this.tagName = tag.toUpperCase()
    this.nodeName = this.tagName
    this.classList = new FakeClassList(this)
    this.style = new FakeStyle() as never
  }

  setAttribute(k: string, v: unknown) {
    this.attrs.set(k, String(v))
    if (k === 'class') {
      // Replace, then rebuild the set: `classList.add` writes back through
      // `setClassAttribute`, which does not come here.
      for (const c of this.classList.value.split(/\s+/).filter(Boolean)) this.classList.remove(c)
      for (const c of String(v).split(/\s+/).filter(Boolean)) this.classList.add(c)
    }
    if (k === 'disabled') this.disabled = true
  }
  setClassAttribute(v: string) { this.attrs.set('class', v) }
  getAttribute(k: string) { return this.attrs.get(k) ?? null }
  hasAttribute(k: string) { return this.attrs.has(k) }
  removeAttribute(k: string) {
    this.attrs.delete(k)
    if (k === 'disabled') this.disabled = false
  }
  get className() { return this.attrs.get('class') ?? '' }
  set className(v: string) { this.setAttribute('class', v) }
  get uidKey() { return String(this.uid) }
  get id() { return this.attrs.get('id') ?? '' }
  set id(v: string) { this.setAttribute('id', v) }

  focus() { document.activeElement = this }
  blur() {}
  click() { this.dispatchEvent(new FakeEvent('click', { bubbles: true })) }
  setSelectionRange() {}
  select() {}
  getBoundingClientRect() {
    return { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0,
             width: 0, height: 0, toJSON() { return this } }
  }
  scrollTo() {}
  scrollIntoView() {}
  getClientRects() { return [] }

  addEventListener(
    type: string, fn: (e: FakeEvent) => void,
    opts?: { once?: boolean } | boolean,
  ) {
    const once = typeof opts === 'object' ? !!opts.once : false
    const list = this.listeners.get(type) ?? []
    list.push({ fn, once })
    this.listeners.set(type, list)
  }
  removeEventListener(type: string, fn: (e: FakeEvent) => void) {
    this.listeners.set(type, (this.listeners.get(type) ?? []).filter((l) => l.fn !== fn))
  }
  /** Bubbles like the real thing: this element, then its ancestors.
   *
   *  `target` is set once, on the node the event started at, and inherited
   *  by every ancestor it reaches; `currentTarget` is the node whose
   *  listener is running. React finds the component a click belongs to from
   *  `event.target` — without both, a click on a button reaches the root
   *  listener and is attributed to nothing. An event that reaches the top of
   *  a tree still reaches the document, which is where React's listener for
   *  a PORTALED subtree lives. */
  dispatchEvent(e: FakeEvent) {
    if (!e.target) e.target = this
    const prev = this.currentTarget
    this.currentTarget = this
    for (const l of [...(this.listeners.get(e.type) ?? [])]) {
      l.fn.call(this, e)
      if (l.once) this.removeEventListener(e.type, l.fn)
    }
    if (e.bubbles) {
      if (this.parentNode) this.parentNode.dispatchEvent(e)
      else if (this !== document && this.ownerDocument) this.ownerDocument.dispatchEvent(e)
    }
    this.currentTarget = prev
    return !e.defaultPrevented
  }

  // ---- queries: a scan with a handful of selector forms, not an engine.
  private static matches(el: FakeElement, sel: string) {
    if (/^[a-z]+$/i.test(sel)) return el.tagName === sel.toUpperCase()
    const attr = /^\[([a-z-]+)(?:="([^"]*)")?\]$/.exec(sel)
    if (attr) {
      return el.hasAttribute(attr[1])
        && (attr[2] === undefined || el.getAttribute(attr[1]) === attr[2])
    }
    if (sel.startsWith('.')) return el.classList.contains(sel.slice(1))
    return sel === '*'
  }
  querySelectorAll(sel: string): FakeElement[] {
    const out: FakeElement[] = []
    for (const c of this.getElementsByTagName('*')) {
      if (FakeElement.matches(c, sel)) out.push(c)
    }
    return out
  }
  querySelector(sel: string) { return this.querySelectorAll(sel)[0] ?? null }
  /** This element, then its ancestors. Never moves anything: the first
   *  version wrapped the node in a temporary parent to reuse the scan,
   *  which detached live inputs from their form. */
  closest(sel: string): FakeElement | null {
    let n: FakeNode | null = this
    while (n) {
      if (n instanceof FakeElement && FakeElement.matches(n, sel)) return n
      n = n.parentNode
    }
    return null
  }

  get innerHTML(): string { return this.childNodes.map((c) => c.innerHTML).join('') }
  get outerHTML(): string {
    const attrs = [...this.attrs].map(([k, v]) => ` ${k}="${v}"`).join('')
    const tag = this.tagName.toLowerCase()
    return `<${tag}${attrs}>${this.innerHTML}</${tag}>`
  }
}

class FakeDocument extends FakeElement {
  body: FakeElement
  documentElement: FakeElement
  head: FakeElement
  activeElement: FakeElement | null = null
  visibilityState = 'visible'
  styleSheets: unknown[] = []
  defaultView: Record<string, unknown> | null = null

  constructor() {
    super(null, 'document')
    this.nodeType = 9
    this.ownerDocument = this
    this.documentElement = new FakeElement(this, 'html')
    this.head = new FakeElement(this, 'head')
    this.body = new FakeElement(this, 'body')
    this.documentElement.appendChild(this.head)
    this.documentElement.appendChild(this.body)
    this.appendChild(this.documentElement)
  }
  createElement(tag: string) {
    if (String(tag).toLowerCase() === 'textarea') return new FakeTextAreaElement(this, tag)
    if (String(tag).toLowerCase() === 'input') {
      return new FakeInputElement(this, tag) as unknown as FakeElement
    }
    const el = new FakeElement(this, tag)
    if (String(tag).toLowerCase() === 'style') el.sheet = new FakeStyleSheet()
    return el
  }
  createElementNS(_ns: string, tag: string) { return new FakeElement(this, tag) }
  createTextNode(v: string) { return new FakeText(this, v) }
  createComment(v: string) { return new FakeText(this, v) }
  createDocumentFragment() { return new FakeDocumentFragment(this) }
  getSelection() {
    return { rangeCount: 0, anchorNode: null, focusNode: null,
             removeAllRanges() {}, addRange() {}, getRangeAt: () => null }
  }
  hasFocus() { return !!this.activeElement }
  getElementById(id: string) {
    return this.getElementsByTagName('*')
      .find((e) => e.getAttribute('id') === id) ?? null
  }
}

/** The one element type whose constructor has to be distinct: the test
 *  types into a field through `HTMLInputElement.prototype`'s `value`
 *  setter, exactly as it would in a browser. That needs an accessor ON THE
 *  prototype -- a plain field lives on the instance and leaves the
 *  descriptor undefined, which silently typed nothing. */
class FakeInputElement extends FakeElement {
  private _value = ''
  get value() { return this._value }
  set value(v: string) { this._value = String(v) }
}
class FakeTextAreaElement extends FakeInputElement {}

/** `ModalManager` asks `parentNode instanceof DocumentFragment` when it
 *  mounts a Modal's container; nothing here is ever one. */
class FakeDocumentFragment extends FakeElement {
  constructor(owner: FakeDocument | null) {
    super(owner, 'fragment')
    this.nodeType = 11
  }
}

// ----------------------------------------------------------------- events
export class FakeEvent {
  type: string
  bubbles: boolean
  defaultPrevented = false
  target: FakeNode | null = null
  currentTarget: FakeNode | null = null
  detail?: unknown
  key?: string
  cancelable = true
  which = 0
  constructor(
    type: string,
    opts: { bubbles?: boolean; detail?: unknown; key?: string } = {},
  ) {
    this.type = type
    this.bubbles = !!opts.bubbles
    this.detail = opts.detail
    this.key = opts.key
  }
  preventDefault() { this.defaultPrevented = true }
  stopPropagation() {}
  stopImmediatePropagation() {}
}
class FakeKeyboardEvent extends FakeEvent {}
class FakeMouseEvent extends FakeEvent {}

// --------------------------------------------------------------- WebSocket
export const CONNECTING = 0
export const OPEN = 1
export const CLOSING = 2
export const CLOSED = 3

/** One socket the product opened. The test reads `sent` and drives `recv`. */
export class FakeSocket {
  // The readyState constants live on the CONSTRUCTOR, as they do on the
  // browser's WebSocket. Without them `WebSocket.OPEN` is `undefined`,
  // every `readyState === WebSocket.OPEN` guard is false, and the product
  // silently sends nothing -- which is how this harness caught a `stop`
  // that was never sent.
  static readonly CONNECTING = CONNECTING
  static readonly OPEN = OPEN
  static readonly CLOSING = CLOSING
  static readonly CLOSED = CLOSED
  readonly CONNECTING = CONNECTING
  readonly OPEN = OPEN
  readonly CLOSING = CLOSING
  readonly CLOSED = CLOSED

  url: string
  readyState = CONNECTING
  binaryType = 'blob'
  sent: string[] = []
  closed = false
  opened = false
  onopen: (() => void) | null = null
  onclose: ((e: { reason: string; code: number }) => void) | null = null
  onerror: (() => void) | null = null
  onmessage: ((e: { data: unknown }) => void) | null = null

  constructor(url: string) {
    this.url = url
    // Through the GLOBAL list, not the local binding: the build can split
    // this module into its own chunk, and a mutable array imported across
    // that boundary is not the same object the test reads.
    ;socketList().push(this)
    // The handshake completes on a TASK, and handlers are attached
    // synchronously after `new WebSocket(...)` in every caller. It must
    // not be a microtask: the product builds its socket inside an `async`
    // function, and the first `await` after construction would queue ahead
    // of it and lose the connection event.
    setTimeout(() => {
      if (this.closed) return
      this.readyState = OPEN
      this.opened = true
      this.onopen?.()
    }, 0)
  }
  get isOpen() { return this.readyState === OPEN }
  send(data: string) {
    if (!this.isOpen) throw new Error('send on a socket that is not open')
    this.sent.push(String(data))
  }
  close(code = 1000, reason = '') {
    if (this.closed) return
    this.closed = true
    this.readyState = CLOSED
    setTimeout(() => { this.onclose?.({ reason, code }) }, 0)
  }
  /** Deliver a frame from the server, as the real one would. */
  recv(data: string | ArrayBuffer) { this.onmessage?.({ data }) }
}
export const sockets: FakeSocket[] = []
/** The one list every part of this harness and the test agree on. */
export function socketList(): FakeSocket[] {
  const g = globalThis as unknown as { __sockets?: FakeSocket[] }
  g.__sockets ??= sockets
  return g.__sockets
}
export function resetSockets() {
  // Truncated in place, never replaced: every holder of this array (the
  // harness, the test, whichever chunk the class landed in) keeps the same
  // object.
  const list = socketList()
  list.splice(0, list.length)
}

class FakeLocation {
  protocol = 'http:'
  host = 'oddjob.acme.example'
  href = 'http://oddjob.acme.example/'
  // `lib/route.ts` reads these on every mount of anything that calls
  // `parse()` (directly, or through `useRouteParam`/`useOrdersDialog`), not
  // only on navigation -- so a component under test need not touch history
  // at all to need them. Fixed at the root with no query, same as `href`.
  pathname = '/'
  search = ''
}

export const document = new FakeDocument()

/** A fresh container under `body`, through the global document, so it is a
 *  node react-dom accepts (`isValidContainer` reads `nodeType`). */
export function newContainer(): FakeElement {
  const el = document.createElement('div')
  document.body.appendChild(el)
  return el
}

// `req()` calls `fetch('/api/...')`. Node's fetch refuses a relative URL
// without a base, so this answers the one route the dialog calls. Every
// request is recorded; a route this does not know throws rather than
// returning `{}`, so a test cannot quietly pass on an empty answer.
const START_REPLY = {
  job: 7, token: 'tok-1', origin: 'https://app.acme.example',
  agent_id: 3, kind: 'signup', allow_invalid_tls: false,
  ws_path: '/api/credentials/live?project=ACME&job=7',
  desktop_ws_path: '/api/credentials/desktop?project=ACME&job=7&viewer=desktop',
}
let startGate: Promise<void> | undefined
export function holdStartReply() {
  const { promise, resolve } = Promise.withResolvers<void>()
  startGate = promise
  return () => { startGate = undefined; resolve() }
}

function install() {
  const g = globalThis as unknown as Record<string, unknown>
  const win = {
    console: globalThis.console,
    isSecureContext: false,
    location: new FakeLocation(),
    // `lib/route.ts`'s `push`/`replace` call these. There is no real
    // navigation here -- nothing updates `location` back from a call, and
    // nothing needs it to: a test that cares what was pushed reads the
    // argument where it can, not the address bar this DOM does not have.
    history: { pushState: () => {}, replaceState: () => {} },
    document,
    addEventListener: (t: string, fn: (e: FakeEvent) => void) =>
      document.addEventListener(t, fn),
    removeEventListener: (t: string, fn: (e: FakeEvent) => void) =>
      document.removeEventListener(t, fn),
    setTimeout, clearTimeout, setInterval, clearInterval,
    requestAnimationFrame: (fn: (t: number) => void) => setTimeout(() => fn(0), 0),
    cancelAnimationFrame: (h: number) => clearTimeout(h),
    matchMedia: () => ({ matches: false, addEventListener() {},
                         removeEventListener() {}, addListener() {}, removeListener() {} }),
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    navigator: { userAgent: 'node', platform: 'linux' },
    KeyboardEvent: FakeKeyboardEvent,
    MouseEvent: FakeMouseEvent,
    Event: FakeEvent,
    HTMLElement: FakeElement,
    HTMLInputElement: FakeInputElement,
    HTMLTextAreaElement: FakeTextAreaElement,
    Element: FakeElement,
    Node: FakeNode,
    DocumentFragment: FakeDocumentFragment,
    WebSocket: FakeSocket,
    // MUI's focus trap and the viewer's own observers. Nothing asserts on
    // them; they exist so an effect can run.
    ResizeObserver: class { observe() {} unobserve() {} disconnect() {} },
    MutationObserver: class { observe() {} disconnect() {} takeRecords() { return [] } },
    IntersectionObserver: class { observe() {} unobserve() {} disconnect() {} },
    HTMLIFrameElement: class HTMLIFrameElement {},
  }
  g.window = win
  document.defaultView = win
  g.document = document
  g.HTMLElement = FakeElement
  g.HTMLInputElement = FakeInputElement
  g.HTMLTextAreaElement = FakeTextAreaElement
  g.Element = FakeElement
  g.Node = FakeNode
  g.Event = FakeEvent
  g.KeyboardEvent = FakeKeyboardEvent
  g.MouseEvent = FakeMouseEvent
  g.DocumentFragment = FakeDocumentFragment
  g.WebSocket = FakeSocket
  g.requestAnimationFrame = win.requestAnimationFrame
  g.cancelAnimationFrame = win.cancelAnimationFrame
  g.ResizeObserver = win.ResizeObserver
  g.MutationObserver = win.MutationObserver
  g.isSecureContext = false
  g.fetch = async (input: string) => {
    const url = String(input)
    if (!url.startsWith('/api/credentials/accounts/record')) {
      throw new Error(`the fake server has no route for ${url}`)
    }
    await startGate
    return {
      ok: true, status: 200, statusText: 'OK',
      json: async () => ({ ...START_REPLY }),
    }
  }
}

install()

/** React's test hooks look for this to know it may run effects eagerly. */
Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
