/**
 * Reading a captured HTTP exchange: separating headers from body, and
 * deciding whether the response is something a browser would have drawn.
 *
 * Pure and DOM-free on purpose. The PacketModal's "AS DRAWN" pane and
 * its header/body panes both lean on these, and being wrong here is
 * silent — a loose split leaves the status line and headers sitting at
 * the top of the rendered page, which is exactly the "AS DRAWN shows
 * captured bytes" report. Exercised directly in `test/logic.test.ts`.
 */

/** The marks of HTML worth drawing: the document landmarks, plus a
 *  spread of common block/inline tags so a fragment with no <html>
 *  wrapper still counts, while JSON, plain text and an XML prolog do
 *  not. Kept deliberately away from `<?xml`/`<svg`-only bodies: the
 *  question is "would a browser have shown a page", not "is this any
 *  kind of markup". */
const HTML_SIGNATURE =
  /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<!--|<(?:div|p|span|table|thead|tbody|tr|td|th|ul|ol|li|dl|h[1-6]|a|img|section|article|main|header|footer|nav|aside|form|button|input|label|select|option|textarea|title|meta|link|style|script|pre|code|blockquote|strong|em|b|i|br|hr|figure|picture|video|audio|canvas|svg)[\s>/]/i

/** The first point a real HTML document begins: a doctype, or the
 *  <html>/<head>/<body> landmark. -1 when there is none (a fragment). */
const HTML_START = /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]/i

/** Does this text begin like an HTTP message — a request line, a
 *  response status line, or a bare header — rather than a bare body?
 *  A body-only capture (a crawled page stored without its headers) is
 *  common, and mistaking the first blank line inside its markup for a
 *  header/body boundary is how headers end up looking like body. */
function looksLikeHttp(text: string): boolean {
  const first = text.split(/\r?\n/, 1)[0] ?? ''
  return /^HTTP\/\d/i.test(first) // response: HTTP/1.1 200 OK
    || /^[A-Z]+ \S+ HTTP\/\d/.test(first) // request: GET /x HTTP/1.1
    || /^[\w-]+:\s/.test(first) // a bare header line: Content-Type: ...
}

/**
 * HTTP separates headers from body with a blank line. Captures are not
 * so tidy: line endings vary (`\r\n`, `\n`, bare `\r`), there may be
 * leading blank lines, the blank line between headers and body can be
 * missing, and a stored response can be body-only or headers-only.
 *
 * Returns `[headers, body]`. A capture that does not begin like an HTTP
 * message is treated as all body — so a body-only page is never split
 * at a blank line inside its own markup, which left header-looking text
 * in `headers` and markup fragments in `body`.
 */
export function split(raw: string | null | undefined): [string, string] {
  if (!raw) return ['', '']
  // Leading blank lines are not a header/body boundary.
  const text = raw.replace(/^(?:\r\n|\n|\r)+/, '')
  if (!text) return ['', '']

  // No HTTP preamble: it is all body. This is the body-only capture.
  if (!looksLikeHttp(text)) return ['', text]

  // The ordinary case: a blank line, in any line-ending flavour.
  const blank = text.match(/\r\n\r\n|\n\n|\r\r/)
  if (blank && blank.index !== undefined) {
    return [text.slice(0, blank.index),
            text.slice(blank.index + blank[0].length)]
  }

  // Headers present but the blank line was dropped (some exports do).
  // Fall back to the newline that precedes the first HTML landmark, so
  // a text/html body is still lifted off its headers instead of being
  // lost. Without a landmark there is nothing to separate — call it
  // all headers (a headers-only / bodiless capture).
  const beforeHtml = text.search(
    /\r?\n(?=\s*(?:<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]))/i)
  if (beforeHtml >= 0) {
    return [text.slice(0, beforeHtml), text.slice(beforeHtml).replace(/^\s+/, '')]
  }
  return [text, '']
}

/**
 * Is this response something a browser would have drawn?
 *
 * HTML when the Content-Type says so, OR — when the headers were not
 * kept — when the body clearly looks like HTML. A declared non-HTML
 * type (JSON, plain text, an image) is a definite answer and is NOT
 * drawn: it belongs in the explanatory fallback, never dumped into the
 * iframe as-is.
 */
export function renderable(headers: string, body: string): boolean {
  if (!body.trim()) return false
  const ct = headers.match(/^content-type:\s*(.*)$/im)?.[1] ?? ''
  if (ct) return /\b(?:text\/html|application\/xhtml\+xml)\b/i.test(ct)
  // A capture whose headers were not kept, or that carried no content
  // type. Judged on the bytes instead — "we did not store the content
  // type" is not a reason to refuse to show somebody their own
  // evidence — but only what clearly reads as HTML.
  return HTML_SIGNATURE.test(body.replace(/^\s+/, '').slice(0, 4000))
}

/**
 * The HTML to hand the iframe. Rendering starts at the first HTML
 * landmark so that nothing ahead of the markup — a status line, a
 * header a loose split left behind, an XML prolog — can appear as text
 * at the top of the drawn page. A fragment with no landmark (judged
 * HTML by its content type, or a bare `<div>…`) is drawn as-is.
 */
export function drawBody(body: string): string {
  const i = body.search(HTML_START)
  return i > 0 ? body.slice(i) : body
}
