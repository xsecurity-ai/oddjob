import { useEffect, useRef, useState } from 'react'
import { Box, ButtonBase, Link, Stack } from '@mui/material'
import type * as Detail from './mapDetail'
import type { Streets } from './streets'
import { acrossAt, flat, unflat } from '../lib/projection'
import { feature } from 'topojson-client'
import type { Topology, GeometryCollection } from 'topojson-specification'
import atlas from 'world-atlas/land-110m.json'
import { neon } from '../theme'

export interface Arc { from: [number, number]; to: [number, number]; live: boolean
  kind: string; host: string; ghost: string; found: boolean }
export interface Point { lat: number; lon: number; count: number; found: boolean
  country: string | null; hosts: string[]
  accuracy_km?: number | null }
export interface Base { id: number; name: string; lat: number | null; lon: number | null
  online: boolean; busy: boolean }

/** Coastlines, once: Natural Earth 1:110m (public domain) via world-atlas. */
const RINGS: [number, number][][] = (() => {
  const topo = atlas as unknown as Topology<{ land: GeometryCollection }>
  const land = feature(topo, topo.objects.land)
  return land.features.flatMap((f) => {
    const g = f.geometry
    const polys = g.type === 'Polygon' ? [g.coordinates]
      : g.type === 'MultiPolygon' ? g.coordinates : []
    return polys.flatMap((p) => p.map((ring) => {
      // Carried past the date line rather than jumping back across the map.
      let last = ring[0][0]
      return ring.map(([lon, lat]) => {
        last = lon + Math.round((last - lon) / 360) * 360
        return [lat, last] as [number, number]
      })
    }))
  })
})()

// Ghosts working and idle, then targets with nothing and something found.
const GHOST = '#ffe13d', IDLE = '#ffffff', CLEAR = '#39ff14', FOUND = '#ff3b4e'

// How far in each layer appears, and how far in one can go.
const BORDERS_AT = 1.6, STATES_AT = 2.5, CAPITALS_AT = 3.5, CITIES_AT = 6
// Pixels to a degree of longitude: where streets come in (about a state across
// the box), and as close as one can go (a city block).
const STREETS_AT = 180, CLOSEST = 512 * 2 ** 18 / 360

// The part of the world drawn, widened if something is located beyond it.
const NORTH = 84, SOUTH = -58

/** A flat network map, in the style of an old hacking game: where the ghosts
 *  are, where the targets are, and the connections between them. Click a
 *  square for its hosts. Zoomed in close, streets and buildings from
 *  OpenFreeMap are drawn beneath it (streets.ts). */
export function WorldMap({ arcs, points, ghosts, onPick }: {
  arcs: Arc[]; points: Point[]; ghosts: Base[]; onPick: (p: Point) => void
}) {
  const ref = useRef<HTMLCanvasElement>(null)
  const under = useRef<HTMLDivElement>(null)
  const [close, setClose] = useState(false)
  const data = useRef({ arcs, points, ghosts, onPick })
  const zoomBy = useRef<(factor: number | null) => void>(() => {})
  // The draw loop reads the newest data without being torn down for it.
  useEffect(() => { data.current = { arcs, points, ghosts, onPick } })

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    let frame = 0
    let drawn: unknown = null
    // Zoom 1 is the whole world; `lon`/`lat` is what sits in the middle.
    const view = { zoom: 1, lon: 0, lat: (NORTH + SOUTH) / 2 }
    let moved = true, detail: typeof Detail | null = null, loading = false, gone = false
    let roads: Streets | null = null, asked = false, shown = false
    /** Degrees to pixels, and the size, as last drawn. */
    let k = 1, size = { w: 1, h: 1 }
    let home = (NORTH + SOUTH) / 2
    const zoomAt = (factor: number, x = size.w / 2, y = size.h / 2) => {
      const fit = k / view.zoom
      const zoom = Math.min(CLOSEST / fit, Math.max(1, view.zoom * factor))
      // What is under the pointer stays under it.
      const dx = x - size.w / 2, dy = y - size.h / 2
      const lon = view.lon + dx / k, lat = unflat(flat(view.lat, view.zoom) - dy / k, view.zoom)
      view.lon = lon - dx / (fit * zoom)
      view.lat = unflat(flat(lat, zoom) + dy / (fit * zoom), zoom)
      view.zoom = zoom; k = fit * zoom; moved = true
      if (zoom === 1) { view.lon = 0; view.lat = home }
      if (zoom >= BORDERS_AT && !detail && !loading) {
        loading = true
        import('./mapDetail').then((m) => { if (!gone) { detail = m; moved = true } })
          .catch(() => { loading = false })
      }
      if (k >= STREETS_AT && !asked) {
        asked = true
        import('./streets').then((m) => {
          if (gone || !under.current) return
          roads = m.streets(under.current, () => { moved = true })
          moved = true
        }).catch(() => { /* no WebGL, or offline: the drawn map stays */ })
      }
    }
    zoomBy.current = (factor) => zoomAt(factor ?? 0)
    let hits: { x: number; y: number; p: Point }[] = []

    const draw = (now: number) => {
      frame = requestAnimationFrame(draw)
      const ratio = window.devicePixelRatio || 1
      const w = canvas.clientWidth, h = canvas.clientHeight
      const resized = canvas.width !== Math.round(w * ratio)
        || canvas.height !== Math.round(h * ratio)
      // A still map is only drawn again when its data or its size changes.
      const moving = !still && data.current.arcs.some((a) => a.live)
      if (!resized && !moving && !moved && drawn === data.current) return
      drawn = data.current
      moved = false
      if (resized) {
        canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio)
      }
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
      // Degrees to pixels, the same both ways, centred in the box.
      const lats = [...data.current.points.map((p) => p.lat),
                    ...data.current.ghosts.flatMap((g) => g.lat ?? [])]
      const north = Math.max(NORTH, ...lats.map((lat) => lat + 3))
      const south = Math.min(SOUTH, ...lats.map((lat) => lat - 3))
      home = (north + south) / 2
      size = { w, h }
      k = Math.min(w / 360, h / (north - south)) * view.zoom
      if (view.zoom === 1) view.lat = home
      view.lon = Math.max(-180, Math.min(180, view.lon))
      view.lat = Math.max(south, Math.min(north, view.lat))
      const middle = flat(view.lat, view.zoom)
      const see = ([lat, lon]: [number, number]): [number, number] =>
        [w / 2 + (lon - view.lon) * k, h / 2 - (flat(lat, view.zoom) - middle) * k]
      if (roads && k >= STREETS_AT) roads.look(view.lon, view.lat, k)
      const onStreets = !!roads?.ready() && k >= STREETS_AT
      if (onStreets !== shown) { shown = onStreets; setClose(onStreets) }
      ctx.clearRect(0, 0, w, h)
      if (!onStreets) {
        // Its own dark screen, whatever the theme.
        ctx.fillStyle = '#020a1c'
        ctx.fillRect(0, 0, w, h)
      }
      const [left, top] = see([north, -180])
      /** Whether any of a box, shifted by `turn` degrees, is on screen. */
      const shows = (box: Detail.Path['box'], turn: number) => {
        const [x0, y1] = see([box[1], box[0] + turn]), [x1, y0] = see([box[3], box[2] + turn])
        return x1 >= 0 && x0 <= w && y1 >= 0 && y0 <= h
      }
      const trace = (paths: Detail.Path[], close: boolean) => {
        ctx.beginPath()
        for (const turn of [-360, 0, 360]) {
          for (const { at, box } of paths) {
            if (!shows(box, turn)) continue
            for (let i = 0; i < at.length; i += 2) {
              const [x, y] = see([at[i + 1], at[i] + turn])
              if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y)
            }
            if (close) ctx.closePath()
          }
        }
      }

      ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(70,110,220,0.14)'
      ctx.beginPath()
      for (let x = 0; x <= w; x += 24) { ctx.moveTo(x + 0.5, 0); ctx.lineTo(x + 0.5, h) }
      for (let y = 0; y <= h; y += 24) { ctx.moveTo(0, y + 0.5); ctx.lineTo(w, y + 0.5) }
      ctx.stroke()

      const bottom = see([south, -180])[1]
      ctx.save()
      ctx.beginPath(); ctx.rect(left, top, 360 * k, bottom - top); ctx.clip()
      // The finer coastline once zoomed in and loaded; the coarse one until then.
      ctx.beginPath()
      if (onStreets) {
        // Everything from here to the cities is in the picture beneath.
      } else if (detail && view.zoom >= BORDERS_AT) {
        trace(detail.LAND, true)
      } else {
        ctx.beginPath()
        // Three times over, so what was carried off one edge comes in at the other.
        for (const turn of [-360, 0, 360]) {
          for (const ring of RINGS) {
            ring.forEach(([lat, lon], i) => {
              const [x, y] = see([lat, lon + turn])
              if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y)
            })
            ctx.closePath()
          }
        }
      }
      ctx.fillStyle = '#10276b'; ctx.fill()
      ctx.strokeStyle = '#4a72d9'; ctx.lineWidth = 0.8; ctx.stroke()
      if (!onStreets && detail && view.zoom >= STATES_AT) {
        trace(detail.STATES, false)
        ctx.strokeStyle = 'rgba(122,156,240,0.45)'; ctx.lineWidth = 0.6; ctx.stroke()
      }
      if (!onStreets && detail && view.zoom >= BORDERS_AT) {
        trace(detail.BORDERS, false)
        ctx.strokeStyle = '#9db8ff'; ctx.lineWidth = 1; ctx.stroke()
      }
      if (!onStreets && detail && view.zoom >= CAPITALS_AT) {
        ctx.font = "10px 'Share Tech Mono', monospace"
        const taken: [number, number, number, number][] = []
        for (const c of detail.CITIES) {
          // Capitals first; other cities closer in, the biggest first.
          if (!c.capital && (view.zoom < CITIES_AT || c.rank > (view.zoom < 12 ? 3 : 6))) continue
          const [x, y] = see([c.lat, c.lon])
          if (x < 0 || x > w || y < 0 || y > h) continue
          ctx.fillStyle = c.capital ? '#ffffff' : '#9fb4e8'
          ctx.beginPath(); ctx.arc(x, y, c.capital ? 2.5 : 1.5, 0, Math.PI * 2); ctx.fill()
          const box: [number, number, number, number] =
            [x + 5, y - 6, x + 5 + ctx.measureText(c.name).width, y + 5]
          // A name that would sit on another is left off; its dot stays.
          if (taken.some((t) => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1])) continue
          taken.push(box)
          ctx.fillText(c.name, box[0], y + 3)
        }
      }
      ctx.restore()

      const { arcs: A, points: P, ghosts: G } = data.current
      A.forEach((a, i) => {
        const [x0, y0] = see(a.from), [x1, y1] = see(a.to)
        ctx.lineWidth = a.live ? 1.3 : 0.8
        const color = a.found ? FOUND : CLEAR
        ctx.strokeStyle = color
        ctx.globalAlpha = a.live ? 0.9 : 0.3
        ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke()
        ctx.globalAlpha = 1
        if (!a.live) return
        // The packet travelling along it, and the box closing on the target.
        const t = still ? 0.6 : ((now / 1800 + i * 0.137) % 1)
        ctx.fillStyle = color
        ctx.fillRect(x0 + (x1 - x0) * t - 2.5, y0 + (y1 - y0) * t - 2.5, 5, 5)
        if (t > 0.8) {
          const size = 6 + (1 - t) * 90
          ctx.strokeStyle = color
          ctx.strokeRect(x1 - size / 2, y1 - size / 2, size, size)
        }
      })

      hits = []
      for (const p of P) {
        const [x, y] = see([p.lat, p.lon])
        if (onStreets && p.accuracy_km) {
          // How far off it may be, which at this distance is what matters.
          const r = p.accuracy_km / 111.32 * k / acrossAt(p.lat)
          ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2)
          ctx.strokeStyle = p.found ? FOUND : CLEAR
          ctx.lineWidth = 1; ctx.setLineDash([4, 6]); ctx.stroke(); ctx.setLineDash([])
        }
        const size = 4 + Math.min(7, Math.log2(p.count) * 1.5)
        ctx.fillStyle = p.found ? FOUND : CLEAR
        ctx.fillRect(x - size / 2, y - size / 2, size, size)
        ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(255,255,255,0.7)'
        ctx.strokeRect(x - size / 2 - 2, y - size / 2 - 2, size + 4, size + 4)
        hits.push({ x, y, p })
      }
      for (const g of G) {
        if (g.lat === null || g.lon === null) continue
        const [x, y] = see([g.lat, g.lon])
        ctx.fillStyle = !g.online ? neon.muted : g.busy ? GHOST : IDLE
        ctx.fillRect(x - 3, y - 3, 6, 6)
        ctx.font = "10px 'Share Tech Mono', monospace"
        ctx.fillText(g.name, x + 6, y - 4)
      }
    }
    frame = requestAnimationFrame(draw)

    const fingers = new Map<number, { x: number; y: number }>()
    let travelled = 0
    const spot = (e: { clientX: number; clientY: number }) => {
      const box = canvas.getBoundingClientRect()
      return { x: e.clientX - box.left, y: e.clientY - box.top }
    }
    const down = (e: PointerEvent) => {
      if (!fingers.size) travelled = 0
      fingers.set(e.pointerId, spot(e))
      canvas.setPointerCapture(e.pointerId)
    }
    const move = (e: PointerEvent) => {
      const was = fingers.get(e.pointerId)
      if (!was) return
      const now = spot(e)
      const other = [...fingers].find(([id]) => id !== e.pointerId)?.[1]
      if (other) {
        const before = Math.hypot(was.x - other.x, was.y - other.y)
        const after = Math.hypot(now.x - other.x, now.y - other.y)
        if (before > 0) zoomAt(after / before, (now.x + other.x) / 2, (now.y + other.y) / 2)
      } else if (view.zoom > 1) {
        view.lon -= (now.x - was.x) / k
        view.lat = unflat(flat(view.lat, view.zoom) + (now.y - was.y) / k, view.zoom)
        moved = true
      }
      travelled += Math.abs(now.x - was.x) + Math.abs(now.y - was.y)
      fingers.set(e.pointerId, now)
    }
    const up = (e: PointerEvent) => {
      if (!fingers.delete(e.pointerId) || travelled >= 5 || e.type === 'pointercancel') return
      const at = spot(e)
      const hit = hits.find((q) => Math.hypot(q.x - at.x, q.y - at.y) < 9)
      if (hit) data.current.onPick(hit.p)
    }
    const wheel = (e: WheelEvent) => {
      // Scrolling out of the whole world scrolls the page, as anywhere else.
      if (view.zoom === 1 && e.deltaY > 0) return
      e.preventDefault()
      const at = spot(e)
      zoomAt(Math.exp(-e.deltaY * 0.0015), at.x, at.y)
    }
    const key = (e: KeyboardEvent) => {
      const pan = ({ ArrowLeft: [-60, 0], ArrowRight: [60, 0], ArrowUp: [0, 60],
                     ArrowDown: [0, -60] } as Record<string, [number, number]>)[e.key]
      if (pan) {
        view.lon += pan[0] / k
        view.lat = unflat(flat(view.lat, view.zoom) + pan[1] / k, view.zoom)
        moved = true
      }
      else if (e.key === '+' || e.key === '=') zoomAt(1.5)
      else if (e.key === '-') zoomAt(1 / 1.5)
      else if (e.key === '0') zoomAt(0)
      else return
      e.preventDefault()
    }
    canvas.addEventListener('pointerdown', down)
    canvas.addEventListener('pointermove', move)
    canvas.addEventListener('pointerup', up)
    canvas.addEventListener('pointercancel', up)
    canvas.addEventListener('wheel', wheel, { passive: false })
    canvas.addEventListener('keydown', key)
    return () => {
      gone = true
      roads?.remove()
      cancelAnimationFrame(frame)
      canvas.removeEventListener('pointerdown', down)
      canvas.removeEventListener('pointermove', move)
      canvas.removeEventListener('pointerup', up)
      canvas.removeEventListener('pointercancel', up)
      canvas.removeEventListener('wheel', wheel)
      canvas.removeEventListener('keydown', key)
    }
  }, [])

  return (
    <Box sx={{ position: 'relative', width: '100%', height: '100%', borderRadius: 'inherit',
               overflow: 'hidden' }}>
      <div ref={under} aria-hidden style={{ position: 'absolute', inset: 0,
                                            visibility: close ? 'visible' : 'hidden' }} />
      <canvas ref={ref} role="img" tabIndex={0}
        aria-label="World map of current activity. Plus and minus zoom, arrow keys move; pick a location from the list."
        style={{ position: 'relative', width: '100%', height: '100%', display: 'block', cursor: 'grab',
                 touchAction: 'none' }} />
      <Stack sx={{ position: 'absolute', right: 8, bottom: 8, bgcolor: 'rgba(2,10,28,0.85)',
                   border: '1px solid #4a72d9', borderRadius: 1 }}>
        {([['Zoom in', '+', 1.7], ['Zoom out', '−', 1 / 1.7], ['Whole world', '⌂', null]] as const)
          .map(([name, sign, factor]) => (
            <ButtonBase key={name} aria-label={name} title={name}
              onClick={() => zoomBy.current(factor)}
              sx={{ width: 30, height: 30, color: '#cfdcff', fontSize: 18,
                    '&:focus-visible': { outline: '2px solid #9db8ff' } }}>{sign}</ButtonBase>
          ))}
      </Stack>
      {close && (
        <Box sx={{ position: 'absolute', left: 10, top: 8, px: 1, py: 0.5, borderRadius: 1,
                   bgcolor: 'rgba(2,10,28,0.85)', color: '#cfdcff', fontSize: 11 }}>
          A place comes from an IP address: right to about a city, not a building.
          <Box sx={{ color: '#9fb4e8' }}>
            © {([['OpenFreeMap', 'https://openfreemap.org'],
                 ['OpenMapTiles', 'https://www.openmaptiles.org/'],
                 ['OpenStreetMap', 'https://www.openstreetmap.org/copyright']] as const)
              .map(([who, href], i) => (
                <span key={who}>{i > 0 && ' · '}
                  <Link href={href} target="_blank" rel="noreferrer" color="inherit">{who}</Link>
                </span>
              ))}
          </Box>
        </Box>
      )}
    </Box>
  )
}
