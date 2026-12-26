import { useRef, useState } from 'react'
import { Box, alpha } from '@mui/material'
import type { CloudProvider } from '../lib/api'
import { markerFor, markerRange, markers, moveMarker } from '../lib/cloudSplit'
import { neon } from '../theme'

/** A color and a hatch per cloud, so the parts differ without color too. */
export const cloudLook = (p: CloudProvider): { color: string; hatch: string } => {
  const look: Record<CloudProvider, [string, number | null]> = {
    aws: [neon.orange, null], digitalocean: [neon.cyan, 45],
    gcp: [neon.green, 90], azure: [neon.purple, 135],
  }
  const [color, angle] = look[p]
  return { color, hatch: angle === null ? 'none'
    : `repeating-linear-gradient(${angle}deg, ${alpha(color, 0.3)} 0 2px, transparent 2px 9px)` }
}

interface Part { provider: CloudProvider; name: string; share: number }

/** One bar for 100%, a part per cloud, and a marker between each two. A marker
 *  changes only the clouds beside it, so the total cannot be anything else.
 *
 *  Not MUI's Slider: with two thumbs on one value it always takes the same
 *  one, so a cloud at 0% could not be opened again from the other side. */
export function SplitBar({ parts, onChange, label }: {
  parts: Part[]
  /** Left out: read only, without markers. */
  onChange?: (shares: number[]) => void
  label: string
}) {
  const track = useRef<HTMLDivElement>(null)
  const thumbs = useRef<(HTMLElement | null)[]>([])
  /** The marker being dragged; `i` settles on the first movement. */
  const drag = useRef<{ i: number; x: number; settled: boolean } | null>(null)
  const [active, setActive] = useState<number | null>(null)
  const shares = parts.map((p) => p.share)
  const at = markers(shares)

  const onMove = (e: React.PointerEvent) => {
    const d = drag.current
    const box = track.current?.getBoundingClientRect()
    if (!d || !box || !onChange) return
    const dx = e.clientX - d.x
    if (!d.settled) {
      if (Math.abs(dx) < 2) return
      d.i = markerFor(shares, d.i, dx)
      d.settled = true
      setActive(d.i)
      thumbs.current[d.i]?.focus()
    }
    const next = moveMarker(shares, d.i, ((e.clientX - box.left) / box.width) * 100)
    if (next.some((s, k) => s !== shares[k])) onChange(next)
  }
  const end = () => { drag.current = null; setActive(null) }

  const onKey = (e: React.KeyboardEvent, i: number) => {
    const [low, high] = markerRange(shares, i)
    const to: Record<string, number> = {
      ArrowLeft: at[i] - 1, ArrowDown: at[i] - 1,
      ArrowRight: at[i] + 1, ArrowUp: at[i] + 1,
      PageDown: at[i] - 10, PageUp: at[i] + 10, Home: low, End: high,
    }
    if (!(e.key in to)) return
    e.preventDefault()
    onChange?.(moveMarker(shares, i, to[e.key]))
  }

  return (
    <Box ref={track} role="group" aria-label={label}
      sx={{ position: 'relative', height: 44, my: 0.5, mx: 1.25 }}>
      <Box sx={{ position: 'absolute', inset: '6px 0', display: 'flex',
        borderRadius: 1, overflow: 'hidden',
        border: `1px solid ${alpha(neon.muted, 0.5)}` }}>
        {parts.map((p, i) => {
          const { color, hatch } = cloudLook(p.provider)
          return (
            <Box key={p.provider} title={`${p.name} ${p.share}%`}
              data-share={`${p.provider}:${p.share}`}
              sx={{ width: `${p.share}%`, minWidth: 0, overflow: 'hidden',
                containerType: 'inline-size',
                backgroundColor: alpha(color, 0.2), backgroundImage: hatch,
                borderBottom: p.share ? `3px solid ${color}` : 'none',
                borderLeft: i && p.share ? `1px solid ${alpha(neon.text, 0.5)}` : 'none',
                display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              {/* The name goes when it does not fit; the list below has it. */}
              <Box component="span" sx={{ fontSize: 12, whiteSpace: 'nowrap',
                color: neon.text, px: 0.5, borderRadius: 0.5,
                backgroundColor: alpha(neon.bg, 0.75),
                '@container (max-width: 34px)': { display: 'none' } }}>
                <Box component="span" sx={{
                  '@container (max-width: 118px)': { display: 'none' } }}>{p.name} </Box>
                {p.share}%
              </Box>
            </Box>
          )
        })}
      </Box>
      {onChange && at.map((pos, i) => {
        const same = at.map((_, k) => k).filter((k) => at[k] === pos)
        // Markers on one spot fan out a little, so each can be seen and hit.
        const nudge = (same.indexOf(i) - (same.length - 1) / 2) * 12
        const [low, high] = markerRange(shares, i)
        const [a, b] = [parts[i], parts[i + 1]]
        return (
          <Box key={i} ref={(el: HTMLElement | null) => { thumbs.current[i] = el }}
            role="slider" tabIndex={0} aria-orientation="horizontal"
            aria-label={`Split between ${a.name} and ${b.name}`}
            aria-valuemin={low} aria-valuemax={high} aria-valuenow={pos}
            aria-valuetext={`${a.name} ${a.share}%, ${b.name} ${b.share}%`}
            onKeyDown={(e) => onKey(e, i)}
            onPointerDown={(e) => {
              if (e.button !== 0) return
              e.preventDefault()
              e.currentTarget.setPointerCapture(e.pointerId)
              e.currentTarget.focus()
              drag.current = { i, x: e.clientX, settled: same.length === 1 }
              setActive(i)
            }}
            onPointerMove={onMove} onPointerUp={end} onPointerCancel={end}
            sx={{ position: 'absolute', top: 0, bottom: 0, width: 24, ml: '-12px',
              left: `calc(${pos}% + ${nudge}px)`, cursor: 'ew-resize',
              touchAction: 'none', zIndex: active === i ? 3 : 2, outline: 'none',
              display: 'flex', justifyContent: 'center',
              '&::before': { content: '""', width: 8, borderRadius: 1,
                backgroundColor: neon.text, border: `2px solid ${neon.bg}`,
                boxSizing: 'content-box' },
              '&:focus-visible::before, &:hover::before': {
                boxShadow: `0 0 0 3px ${neon.pink}` } }} />
        )
      })}
    </Box>
  )
}
