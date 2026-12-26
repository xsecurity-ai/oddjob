import { useEffect, useRef } from 'react'
import { feature } from 'topojson-client'
import type { Topology, GeometryCollection } from 'topojson-specification'
import atlas from 'world-atlas/land-110m.json'
import { neon } from '../theme'

export interface Arc { from: [number, number]; to: [number, number]; live: boolean
  kind: string; host: string; ghost: string; found: boolean }
export interface Point { lat: number; lon: number; count: number; found: boolean
  country: string | null; hosts: string[] }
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

// The part of the world drawn, widened if something is located beyond it.
const NORTH = 84, SOUTH = -58

/** A flat network map, in the style of an old hacking game: where the ghosts
 *  are, where the targets are, and the connections between them. Click a
 *  square for its hosts. */
export function WorldMap({ arcs, points, ghosts, onPick }: {
  arcs: Arc[]; points: Point[]; ghosts: Base[]; onPick: (p: Point) => void
}) {
  const ref = useRef<HTMLCanvasElement>(null)
  const data = useRef({ arcs, points, ghosts, onPick })
  // The draw loop reads the newest data without being torn down for it.
  useEffect(() => { data.current = { arcs, points, ghosts, onPick } })

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    let frame = 0
    let drawn: unknown = null
    let hits: { x: number; y: number; p: Point }[] = []

    const draw = (now: number) => {
      frame = requestAnimationFrame(draw)
      const ratio = window.devicePixelRatio || 1
      const w = canvas.clientWidth, h = canvas.clientHeight
      const resized = canvas.width !== Math.round(w * ratio)
        || canvas.height !== Math.round(h * ratio)
      // A still map is only drawn again when its data or its size changes.
      const moving = !still && data.current.arcs.some((a) => a.live)
      if (!resized && !moving && drawn === data.current) return
      drawn = data.current
      if (resized) {
        canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio)
      }
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
      // Its own dark screen, whatever the theme.
      ctx.fillStyle = '#020a1c'
      ctx.fillRect(0, 0, w, h)
      // Degrees to pixels, the same both ways, centred in the box.
      const lats = [...data.current.points.map((p) => p.lat),
                    ...data.current.ghosts.flatMap((g) => g.lat ?? [])]
      const north = Math.max(NORTH, ...lats.map((lat) => lat + 3))
      const south = Math.min(SOUTH, ...lats.map((lat) => lat - 3))
      const k = Math.min(w / 360, h / (north - south))
      const left = (w - 360 * k) / 2, top = (h - (north - south) * k) / 2
      const see = ([lat, lon]: [number, number]): [number, number] =>
        [left + (lon + 180) * k, top + (north - lat) * k]

      ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(70,110,220,0.14)'
      ctx.beginPath()
      for (let x = 0; x <= w; x += 24) { ctx.moveTo(x + 0.5, 0); ctx.lineTo(x + 0.5, h) }
      for (let y = 0; y <= h; y += 24) { ctx.moveTo(0, y + 0.5); ctx.lineTo(w, y + 0.5) }
      ctx.stroke()

      ctx.save()
      ctx.beginPath(); ctx.rect(left, top, 360 * k, (north - south) * k); ctx.clip()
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
      ctx.fillStyle = '#10276b'; ctx.fill()
      ctx.strokeStyle = '#4a72d9'; ctx.lineWidth = 0.8; ctx.stroke()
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

    const click = (e: MouseEvent) => {
      const box = canvas.getBoundingClientRect()
      const hit = hits.find((q) =>
        Math.hypot(q.x - (e.clientX - box.left), q.y - (e.clientY - box.top)) < 9)
      if (hit) data.current.onPick(hit.p)
    }
    canvas.addEventListener('click', click)
    return () => {
      cancelAnimationFrame(frame)
      canvas.removeEventListener('click', click)
    }
  }, [])

  return <canvas ref={ref} role="img"
    aria-label="World map of current activity. Pick a location from the list."
    style={{ width: '100%', height: '100%', display: 'block', borderRadius: 'inherit' }} />
}
