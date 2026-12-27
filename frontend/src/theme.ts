import { createTheme, alpha } from '@mui/material/styles'
import { DEFAULT_THEME, byId, type ThemeDef } from './palettes'

/**
 * The active palette.
 *
 * The rule applied throughout: the accent colors are for CHROME, not for
 * DATA. Headers, borders, counts and accents are colored; the actual cell
 * text stays at full contrast. A table where every row glows is unreadable
 * after about ten seconds, which defeats the point of the tool.
 *
 * `neon` is a MUTABLE object, deliberately. Twenty-three components call
 * `alpha(neon.pink, 0.2)` at render time, and `alpha()` needs a real color
 * — it cannot take a CSS variable. So switching themes rewrites this
 * object in place and remounts the tree, which re-runs every one of those
 * calls with the new values. The alternative was threading a palette prop
 * through twenty-three files for no behavioural gain.
 *
 * The key names are historical (they come from Synthwave '84) and are read
 * as semantic slots — see palettes.ts.
 */
export const neon = { ...byId(DEFAULT_THEME).palette }

/** The whole active theme definition, not just its colors. */
export let active: ThemeDef = byId(DEFAULT_THEME)

/** A module-level object built from the palette. Modules load before the saved
 *  theme is applied, so one written as a plain literal keeps the default
 *  theme's colors; this is built again whenever the theme changed. */
export function themed<T extends object>(make: () => T): T {
  let made: T | undefined
  let of: ThemeDef | undefined
  const now = () => {
    if (!made || of !== active) [made, of] = [make(), active]
    return made
  }
  return new Proxy({} as T, {
    get: (_, k) => Reflect.get(now(), k),
    has: (_, k) => Reflect.has(now(), k),
    ownKeys: () => Reflect.ownKeys(now()),
    getOwnPropertyDescriptor: (_, k) => Reflect.getOwnPropertyDescriptor(now(), k),
  })
}

/** Accent halo. Kept subtle — two layers, not five.
 *
 *  Returns nothing on a theme that does not suit it: on a light scheme a
 *  halo reduces contrast rather than adding emphasis, so Solarized Light
 *  gets flat text however enthusiastic the caller is. */
export const glow = (c: string, strength = 1) =>
  active.glow
    ? `0 0 ${2 * strength}px ${alpha(c, 0.9)}, 0 0 ${10 * strength}px ${alpha(c, 0.45)}`
    : 'none'

/** "There is something here you have not read yet."
 *
 *  A pulse rather than a hard on/off: a square blink at this size
 *  reads as a rendering fault, and an operator's first instinct is to
 *  reload rather than to look.
 *
 *  Reduced motion gets the color and the halo with no animation. The
 *  point is that the item stands out from the ones around it, and
 *  that survives holding it still -- dropping the signal entirely
 *  would mean an operator who asked for less motion is simply not
 *  told their shell called back.
 */
export const blink = (c: string) => ({
  color: c,
  textShadow: glow(c, 1.2),
  animation: 'oddjob-blink 1.15s ease-in-out infinite',
  '@keyframes oddjob-blink': {
    '0%, 100%': { opacity: 1 },
    '50%': { opacity: 0.35 },
  },
  '@media (prefers-reduced-motion: reduce)': { animation: 'none' },
})

/** Every tab strip in the app, so they cannot drift apart.
 *
 *  Lived in WebView while it was the only view with tabs; moved
 *  here when Vulns grew a second strip, because two copies of this
 *  object is how one of them ends up 2px taller than the other. */
export const TAB_SX = {
  minHeight: 34, py: 0.5, fontSize: 12, textTransform: 'none' as const,
}

/** Swap the palette in place. Callers must remount for it to take effect. */
export function applyPalette(id: string): ThemeDef {
  const def = byId(id)
  Object.assign(neon, def.palette)
  active = def
  const root = document.documentElement
  root.dataset.theme = def.id
  root.dataset.decor = def.decor
  root.dataset.scanlines = def.scanlines ? 'on' : 'off'
  root.dataset.mode = def.mode
  // Exposed for index.css, which draws the background treatment and the
  // Neon Dreams bloom and cannot import from TypeScript.
  for (const [k, v] of Object.entries(def.palette)) {
    root.style.setProperty(`--c-${k}`, v)
  }
  document.body.style.background = def.palette.bg
  return def
}

export const buildTheme = (def: ThemeDef = active) => createTheme({
  palette: {
    mode: def.mode,
    background: { default: neon.bg, paper: neon.paper },
    primary: { main: neon.pink },
    secondary: { main: neon.cyan },
    error: { main: neon.red },
    warning: { main: neon.orange },
    success: { main: neon.green },
    info: { main: neon.cyan },
    text: { primary: neon.text, secondary: neon.muted },
    divider: alpha(neon.pink, 0.22),
  },
  // Windows 9x had no rounded corners anywhere.
  shape: { borderRadius: def.chrome === 'win9x' ? 0 : 6 },
  typography: {
    // A theme may bring its own face. Windows 95 in Orbitron is not
    // Windows 95; it is Synthwave with grey boxes.
    fontFamily: def.font
      ?? `'Share Tech Mono', ui-monospace, SFMono-Regular, Menlo, monospace`,
    fontSize: 13.5,
    h1: { fontFamily: def.font ?? `'Orbitron', sans-serif`, fontWeight: 800,
          letterSpacing: def.font ? 0 : '0.14em' },
    h6: { fontFamily: def.font ?? `'Orbitron', sans-serif`, fontWeight: 700,
          letterSpacing: def.font ? 0 : '0.18em' },
    button: { fontFamily: def.font ?? `'Orbitron', sans-serif`, fontWeight: 600,
              letterSpacing: def.font ? 0 : '0.1em' },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        '*::-webkit-scrollbar': { width: 10, height: 10 },
        '*::-webkit-scrollbar-track': { background: neon.bgDeep },
        '*::-webkit-scrollbar-thumb': {
          background: alpha(neon.pink, 0.35),
          borderRadius: 8,
          '&:hover': { background: alpha(neon.pink, 0.6) },
        },
      },
    },
    MuiAppBar: {
      styleOverrides: {
        root: {
          backgroundColor: alpha(neon.bgDeep, 0.86),
          backdropFilter: 'blur(10px)',
          borderBottom: `1px solid ${alpha(neon.pink, 0.4)}`,
          boxShadow: `0 1px 18px ${alpha(neon.pink, 0.28)}`,
          backgroundImage: 'none',
        },
      },
    },
    MuiPaper: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          border: `1px solid ${alpha(neon.purple, 0.22)}`,
        },
      },
    },
    MuiTab: {
      styleOverrides: {
        root: {
          fontFamily: `'Orbitron', sans-serif`,
          letterSpacing: '0.14em',
          color: neon.muted,
          '&.Mui-selected': { color: neon.cyan, textShadow: glow(neon.cyan, 0.8) },
        },
      },
    },
    MuiChip: {
      styleOverrides: {
        root: { fontFamily: `'Share Tech Mono', monospace`, fontWeight: 700 },
      },
    },
    MuiTooltip: {
      styleOverrides: {
        tooltip: {
          background: neon.bgDeep,
          border: `1px solid ${alpha(neon.cyan, 0.5)}`,
          color: neon.text,
          fontFamily: `'Share Tech Mono', monospace`,
          fontSize: 12.5,
        },
      },
    },
  },
})
