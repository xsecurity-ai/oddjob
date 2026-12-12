import { createContext, useCallback, useContext, useEffect, useMemo, useState,
         type ReactNode } from 'react'
import { CssBaseline, ThemeProvider } from '@mui/material'
import { DEFAULT_THEME, SYSTEM, SYSTEM_DARK, SYSTEM_LIGHT, THEMES, byId,
         type ThemeDef } from '../palettes'
import { applyPalette, buildTheme } from '../theme'

/**
 * Theme and Neon Dreams, held together because they are one decision:
 * both are per-viewer presentation with no effect on anyone else's screen.
 *
 * Stored in localStorage rather than on the user record. It is a per-device
 * preference — the same person wants the dark theme on a laptop at night
 * and the light one on a projector — and a round trip to the server to
 * learn which colors to paint would mean a flash of the wrong theme on
 * every load. Reads and writes are wrapped because localStorage throws in
 * a private window and comes back empty after a data clear.
 *
 * Changing the palette REMOUNTS the tree. `alpha(neon.pink, 0.2)` is
 * evaluated during render in ~23 components, so new colors only reach the
 * screen when those functions run again; bumping a key is what guarantees
 * that, and a theme switch is rare enough that the cost does not matter.
 */

const THEME_KEY = 'oddjob.theme'
const DREAMS_KEY = 'oddjob.neonDreams'

function read(key: string, fallback: string): string {
  try {
    return window.localStorage.getItem(key) ?? fallback
  } catch {
    return fallback
  }
}

function write(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    /* private window, or site data blocked — the choice just will not persist */
  }
}

/** Whether the OS is asking for a dark scheme right now. Defaults to dark if
 *  the query is unavailable (an old browser, a locked-down window) — the app
 *  is dark by default, so that is the least surprising fallback. */
function prefersDark(): boolean {
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches
  } catch {
    return true
  }
}

interface Appearance {
  /** The theme actually on screen. When following the system this is the
   *  resolved dark/light scheme, not the SYSTEM sentinel. */
  theme: ThemeDef
  themes: ThemeDef[]
  /** What the operator picked: a theme id, or SYSTEM. Bind the picker to this,
   *  so "Match system" stays selected rather than jumping to what it resolved to. */
  selection: string
  /** True while the theme is tracking `prefers-color-scheme`. */
  following: boolean
  setTheme: (id: string) => void
  dreams: boolean
  setDreams: (on: boolean) => void
  /** False on themes where a halo would hurt contrast rather than help. */
  dreamsAvailable: boolean
}

const Ctx = createContext<Appearance | null>(null)

export function useAppearance(): Appearance {
  const c = useContext(Ctx)
  if (!c) throw new Error('useAppearance outside AppearanceProvider')
  return c
}

export function AppearanceProvider({ children }: { children: ReactNode }) {
  // `selection` is what the operator chose and what we persist: a real theme
  // id, or the SYSTEM sentinel. SYSTEM is not a palette, so it is resolved
  // below against the live OS scheme rather than handed to applyPalette.
  const [selection, setSelection] = useState(() => {
    const raw = read(THEME_KEY, DEFAULT_THEME)
    return raw === SYSTEM ? SYSTEM : byId(raw).id
  })
  const [osDark, setOsDark] = useState(prefersDark)
  const [dreams, setDreamsState] = useState(() => read(DREAMS_KEY, '0') === '1')
  const [gen, setGen] = useState(0)

  // Follow the OS while "Match system" is selected: re-resolve when the user
  // flips their system between light and dark without touching the app.
  useEffect(() => {
    let mq: MediaQueryList
    try {
      mq = window.matchMedia('(prefers-color-scheme: dark)')
    } catch {
      return
    }
    const onChange = () => setOsDark(mq.matches)
    mq.addEventListener?.('change', onChange)
    return () => mq.removeEventListener?.('change', onChange)
  }, [])

  const following = selection === SYSTEM
  const id = following ? (osDark ? SYSTEM_DARK : SYSTEM_LIGHT) : selection

  // Applied synchronously on first render too, so the page never paints
  // the default palette before switching to the chosen one.
  const def = useMemo(() => {
    const d = applyPalette(id)
    return d
  }, [id])

  useEffect(() => {
    document.body.classList.toggle('neon-dreams', dreams && def.glow)
  }, [dreams, def])

  const setTheme = useCallback((next: string) => {
    const val = next === SYSTEM ? SYSTEM : byId(next).id
    setSelection(val)
    write(THEME_KEY, val)
    setGen((g) => g + 1)
  }, [])

  const setDreams = useCallback((on: boolean) => {
    setDreamsState(on)
    write(DREAMS_KEY, on ? '1' : '0')
  }, [])

  const value = useMemo<Appearance>(() => ({
    theme: def, themes: THEMES, selection, following, setTheme, dreams, setDreams,
    dreamsAvailable: def.glow,
  }), [def, selection, following, setTheme, dreams, setDreams])

  const mui = useMemo(() => buildTheme(def), [def])

  return (
    <Ctx.Provider value={value}>
      <ThemeProvider theme={mui} defaultMode={def.mode}>
        <CssBaseline />
        {/* The remount: see the note at the top. */}
        <div key={`${def.id}-${gen}`} style={{ display: 'contents' }}>
          {children}
        </div>
      </ThemeProvider>
    </Ctx.Provider>
  )
}
