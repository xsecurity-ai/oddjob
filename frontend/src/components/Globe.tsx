import { useEffect, useRef } from 'react'
import { feature } from 'topojson-client'
import type { Topology, GeometryCollection } from 'topojson-specification'
import atlas from 'world-atlas/land-110m.json'
import { neon } from '../theme'

export interface Arc { from: [number, number]; to: [number, number]; live: boolean
  kind: string; host: string; ghost: string }
export interface Point { lat: number; lon: number; count: number; hacked: boolean
  country: string | null; hosts: string[] }
export interface Base { id: number; name: string; lat: number | null; lon: number | null
  online: boolean }

type Vec = [number, number, number]
const RAD = Math.PI / 180
/** Latitude and longitude as a point on the unit sphere. */
const vec = (lat: number, lon: number): Vec => [
  Math.cos(lat * RAD) * Math.sin(lon * RAD), Math.sin(lat * RAD),
  Math.cos(lat * RAD) * Math.cos(lon * RAD)]

/** Coastlines, once: Natural Earth 1:110m (public domain) via world-atlas. */
const RINGS: Vec[][] = (() => {
  const topo = atlas as unknown as Topology<{ land: GeometryCollection }>
  const land = feature(topo, topo.objects.land)
  return land.features.flatMap((f) => {
    const g = f.geometry
    const polys = g.type === 'Polygon' ? [g.coordinates]
      : g.type === 'MultiPolygon' ? g.coordinates : []
    return polys.flatMap((p) => p.map((ring) => ring.map(([lon, lat]) => vec(lat, lon))))
  })
})()

/** A great circle between two places, lifted off the surface in the middle. */
function path(a: Vec, b: Vec, steps = 48): Vec[] {
  const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]))
  const angle = Math.acos(dot)
  const s = Math.sin(angle)
  return Array.from({ length: steps + 1 }, (_, i) => {
    const t = i / steps
    const p = s < 1e-4 ? 1 - t : Math.sin((1 - t) * angle) / s
    const q = s < 1e-4 ? t : Math.sin(t * angle) / s
    const lift = 1 + Math.sin(Math.PI * t) * (0.04 + angle * 0.12)
    return [(a[0] * p + b[0] * q) * lift, (a[1] * p + b[1] * q) * lift,
            (a[2] * p + b[2] * q) * lift] as Vec
  })
}

/** A spinning globe: where the ghosts are, where the targets are, and what
 *  is being run against what. Drag to turn it; click a dot for its hosts. */
export function Globe({ arcs, points, ghosts, onPick }: {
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
    let yaw = 80 * RAD, pitch = 22 * RAD, frame = 0, last = performance.now()
    let drag: { x: number; y: number; moved: number } | null = null
    let hits: { x: number; y: number; p: Point }[] = []

    const draw = (now: number) => {
      const ratio = window.devicePixelRatio || 1
      const w = canvas.clientWidth, h = canvas.clientHeight
      if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) {
        canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio)
      }
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
      ctx.clearRect(0, 0, w, h)
      if (!drag && !still) yaw -= (now - last) * 0.00006
      last = now
      const r = Math.max(10, Math.min(w, h) * 0.42), cx = w / 2, cy = h / 2
      const cyaw = Math.cos(yaw), syaw = Math.sin(yaw)
      const cp = Math.cos(pitch), sp = Math.sin(pitch)
      /** Screen position, and depth: negative is round the back. */
      const see = ([x, y, z]: Vec): [number, number, number] => {
        const x1 = x * cyaw - z * syaw, z1 = x * syaw + z * cyaw
        const y2 = y * cp - z1 * sp, z2 = y * sp + z1 * cp
        return [cx + x1 * r, cy - y2 * r, z2]
      }
      const line = (pts: Vec[], upto = pts.length) => {
        ctx.beginPath()
        let pen = false
        for (let i = 0; i < upto; i++) {
          const [x, y, z] = see(pts[i])
          // Lifted points stay visible past the limb until the globe covers them.
          const hidden = z < 0 && Math.hypot(x - cx, y - cy) < r
          if (hidden) { pen = false; continue }
          if (pen) ctx.lineTo(x, y); else ctx.moveTo(x, y)
          pen = true
        }
        ctx.stroke()
      }

      const sea = ctx.createRadialGradient(cx - r * 0.3, cy - r * 0.3, r * 0.1, cx, cy, r)
      sea.addColorStop(0, 'rgba(20,60,90,0.55)'); sea.addColorStop(1, 'rgba(4,10,24,0.95)')
      ctx.fillStyle = sea
      ctx.shadowColor = neon.cyan; ctx.shadowBlur = 24
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill()
      ctx.shadowBlur = 0
      ctx.lineWidth = 0.5; ctx.strokeStyle = 'rgba(0,229,255,0.12)'
      for (let lat = -60; lat <= 60; lat += 30) {
        line(Array.from({ length: 73 }, (_, i) => vec(lat, i * 5)))
      }
      for (let lon = 0; lon < 360; lon += 30) {
        line(Array.from({ length: 37 }, (_, i) => vec(i * 5 - 90, lon)))
      }
      ctx.lineWidth = 0.9; ctx.strokeStyle = 'rgba(0,229,255,0.6)'
      for (const ring of RINGS) line(ring)

      const { arcs: A, points: P, ghosts: G } = data.current
      hits = []
      for (const p of P) {
        const [x, y, z] = see(vec(p.lat, p.lon))
        if (z < 0) continue
        ctx.fillStyle = p.hacked ? neon.red : neon.yellow
        ctx.globalAlpha = 0.45 + 0.55 * z
        ctx.beginPath()
        ctx.arc(x, y, 1.8 + Math.min(4, Math.log2(p.count)), 0, Math.PI * 2)
        ctx.fill()
        hits.push({ x, y, p })
      }
      ctx.globalAlpha = 1
      A.forEach((a, i) => {
        const pts = path(vec(...a.from), vec(...a.to))
        ctx.lineWidth = a.live ? 1.2 : 0.8
        ctx.strokeStyle = a.live ? 'rgba(255,46,151,0.55)' : 'rgba(255,46,151,0.18)'
        line(pts)
        if (!a.live) return
        // The shot travelling along it, and the ring where it lands.
        const t = still ? 0.6 : ((now / 1800 + i * 0.137) % 1)
        const head = Math.floor(t * (pts.length - 1))
        ctx.strokeStyle = neon.pink; ctx.lineWidth = 2.4
        line(pts.slice(Math.max(0, head - 6), head + 1))
        const [x, y, z] = see(vec(...a.to))
        if (z > 0 && t > 0.8) {
          ctx.lineWidth = 1.2; ctx.globalAlpha = (1 - t) * 5
          ctx.beginPath(); ctx.arc(x, y, (t - 0.8) * 80, 0, Math.PI * 2); ctx.stroke()
          ctx.globalAlpha = 1
        }
      })
      for (const g of G) {
        if (g.lat === null || g.lon === null) continue
        const [x, y, z] = see(vec(g.lat, g.lon))
        if (z < 0) continue
        ctx.fillStyle = g.online ? '#39ff14' : neon.muted
        ctx.fillRect(x - 3, y - 3, 6, 6)
        ctx.font = "10px 'Share Tech Mono', monospace"
        ctx.fillText(g.name, x + 6, y - 4)
      }
      frame = requestAnimationFrame(draw)
    }
    frame = requestAnimationFrame(draw)

    const down = (e: PointerEvent) => {
      drag = { x: e.clientX, y: e.clientY, moved: 0 }
      canvas.setPointerCapture(e.pointerId)
    }
    const move = (e: PointerEvent) => {
      if (!drag) return
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y
      yaw -= dx * 0.005
      pitch = Math.max(-1.3, Math.min(1.3, pitch + dy * 0.005))
      drag = { x: e.clientX, y: e.clientY, moved: drag.moved + Math.abs(dx) + Math.abs(dy) }
    }
    const up = (e: PointerEvent) => {
      if (drag && drag.moved < 4) {
        const box = canvas.getBoundingClientRect()
        const hit = hits.find((q) =>
          Math.hypot(q.x - (e.clientX - box.left), q.y - (e.clientY - box.top)) < 9)
        if (hit) data.current.onPick(hit.p)
      }
      drag = null
    }
    const key = (e: KeyboardEvent) => {
      const turn = ({ ArrowLeft: [0.15, 0], ArrowRight: [-0.15, 0],
                      ArrowUp: [0, 0.15], ArrowDown: [0, -0.15] } as
        Record<string, [number, number]>)[e.key]
      if (!turn) return
      e.preventDefault()
      yaw += turn[0]
      pitch = Math.max(-1.3, Math.min(1.3, pitch + turn[1]))
    }
    canvas.addEventListener('keydown', key)
    canvas.addEventListener('pointerdown', down)
    canvas.addEventListener('pointermove', move)
    canvas.addEventListener('pointerup', up)
    return () => {
      cancelAnimationFrame(frame)
      canvas.removeEventListener('keydown', key)
      canvas.removeEventListener('pointerdown', down)
      canvas.removeEventListener('pointermove', move)
      canvas.removeEventListener('pointerup', up)
    }
  }, [])

  return <canvas ref={ref} tabIndex={0}
    aria-label="World map of current activity. Arrow keys turn it; pick a location below."
    style={{ width: '100%', height: '100%', display: 'block', cursor: 'grab',
             touchAction: 'none' }} />
}
