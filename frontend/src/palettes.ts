/**
 * Color schemes.
 *
 * Every palette fills the same thirteen slots, because ~23 components
 * reference them by name (`neon.pink`, `neon.cyan`, …). Those names are
 * historical — they come from the original Synthwave '84 scheme — and are
 * now read as SEMANTIC SLOTS rather than literal colors:
 *
 *   bg / bgDeep / paper / raised   surfaces, lightest to darkest in a dark
 *                                  theme and the reverse in a light one
 *   pink      the primary accent   headings, the active nav item, the logo
 *   cyan      the secondary accent links, section titles, "info"
 *   green     success / alive / confirmed
 *   yellow    caution / medium severity
 *   orange    high severity
 *   red       critical / pwned / destructive
 *   purple    structural chrome, borders, dividers
 *   text      body text at full contrast
 *   muted     secondary text
 *
 * So `neon.pink` in a Windows 95 theme is navy, and that is correct: the
 * slot means "primary accent", not "pink". Renaming the slots across 23
 * files would be churn with no behavioural gain.
 *
 * CONTRAST IS CHECKED. `text`, `muted` and every accent carry real text
 * (body copy, secondary labels, chip and status text), so each is held to a
 * WCAG floor against the surfaces it prints on by `test/theme.contrast.check.mjs`
 * — body text 4.5:1, secondary text 4.0:1, accents 3.1:1 (they print bold and
 * large). A scheme's canonical hex is kept where it already clears the floor
 * and nudged in lightness, hue preserved, only where it did not: a faint
 * comment-grey that vanished into the background, or a bright accent that sat
 * right on top of a light surface, is the "sometimes you can't see the text"
 * this guards against. Add or edit a theme and run that check.
 *
 * `decor` controls the background treatment. The animated grid horizon and
 * the scanlines belong to Synthwave '84 specifically; drawing them over
 * Solarized Light looks like a rendering fault rather than a style.
 *
 * `glow` controls whether text gets a neon halo. On light themes a halo
 * actively reduces contrast, so it is off and the Neon Dreams toggle has
 * no effect there.
 */

export interface Palette {
  bg: string
  bgDeep: string
  paper: string
  raised: string
  pink: string
  cyan: string
  yellow: string
  orange: string
  green: string
  red: string
  purple: string
  text: string
  muted: string
}

export interface ThemeDef {
  id: string
  name: string
  group: 'Dark' | 'Light' | 'Retro'
  mode: 'dark' | 'light'
  /** Background treatment: the grid + scanlines, or nothing. */
  decor: 'synthwave' | 'none'
  /** Whether text glow suits this scheme at all. */
  glow: boolean
  /** CRT scanline overlay. Only for schemes that are meant to evoke a
   *  monitor from that era — over Catppuccin Latte it is not a style, it
   *  is a dirty screen. */
  scanlines?: boolean
  /** Square corners and hard borders, for the Windows themes. */
  chrome?: 'flat' | 'win9x'
  font?: string
  palette: Palette
}

export const THEMES: ThemeDef[] = [
  {
    id: 'synthwave84', scanlines: true, name: "Synthwave '84", group: 'Dark', mode: 'dark',
    decor: 'synthwave', glow: true,
    palette: {
      bg: '#241b2f', bgDeep: '#1a1526', paper: '#2a2139', raised: '#34294f',
      pink: '#ff7edb', cyan: '#36f9f6', yellow: '#fede5d', orange: '#ff8b39',
      green: '#72f1b8', red: '#fe4450', purple: '#b893ce',
      text: '#f4f4f8', muted: '#a99fc4',
    },
  },
  {
    id: 'dracula', name: 'Dracula', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#282a36', bgDeep: '#21222c', paper: '#2f3141', raised: '#44475a',
      pink: '#ff79c6', cyan: '#8be9fd', yellow: '#f1fa8c', orange: '#ffb86c',
      green: '#50fa7b', red: '#ff5555', purple: '#bd93f9',
      // muted lifted off Dracula's #6272a4 comment, which disappeared into
      // the surfaces (3.0:1) -- hue kept, lightness raised past 4:1.
      text: '#f8f8f2', muted: '#8692b9',
    },
  },
  {
    id: 'tokyonight', name: 'Tokyo Night', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#1a1b26', bgDeep: '#16161e', paper: '#1f2335', raised: '#292e42',
      pink: '#bb9af7', cyan: '#7dcfff', yellow: '#e0af68', orange: '#ff9e64',
      green: '#9ece6a', red: '#f7768e', purple: '#7aa2f7',
      // muted raised off #565f89 (2.8:1), which was unreadable.
      text: '#c0caf5', muted: '#7b83ac',
    },
  },
  {
    id: 'nord', name: 'Nord', group: 'Dark', mode: 'dark',
    decor: 'none', glow: false,
    palette: {
      bg: '#2e3440', bgDeep: '#272c36', paper: '#3b4252', raised: '#434c5e',
      pink: '#88c0d0', cyan: '#8fbcbb', yellow: '#ebcb8b', orange: '#d08770',
      // red lifted off aurora #bf616a (3.0:1 on bg) and muted off #7b88a1.
      green: '#a3be8c', red: '#cb7e85', purple: '#b48ead',
      text: '#eceff4', muted: '#9fa8ba',
    },
  },
  {
    id: 'gruvboxdark', name: 'Gruvbox Dark', group: 'Dark', mode: 'dark',
    decor: 'none', glow: false,
    palette: {
      bg: '#282828', bgDeep: '#1d2021', paper: '#32302f', raised: '#3c3836',
      pink: '#d3869b', cyan: '#8ec07c', yellow: '#fabd2f', orange: '#fe8019',
      green: '#b8bb26', red: '#fb4934', purple: '#d3869b',
      // muted off gruvbox gray #928374, which failed on the raised surface.
      text: '#ebdbb2', muted: '#9d9082',
    },
  },
  {
    id: 'onedark', name: 'One Dark', group: 'Dark', mode: 'dark',
    decor: 'none', glow: false,
    palette: {
      bg: '#282c34', bgDeep: '#21252b', paper: '#2c313c', raised: '#3b4048',
      pink: '#c678dd', cyan: '#56b6c2', yellow: '#e5c07b', orange: '#d19a66',
      green: '#98c379', red: '#e06c75', purple: '#61afef',
      // muted off One Dark comment #5c6370 (2.3:1), which was near-invisible.
      text: '#abb2bf', muted: '#8c93a1',
    },
  },
  {
    id: 'mocha', name: 'Catppuccin Mocha', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#1e1e2e', bgDeep: '#181825', paper: '#242438', raised: '#313244',
      pink: '#f5c2e7', cyan: '#89dceb', yellow: '#f9e2af', orange: '#fab387',
      green: '#a6e3a1', red: '#f38ba8', purple: '#cba6f7',
      text: '#cdd6f4', muted: '#9399b2',
    },
  },
  {
    id: 'monokai', name: 'Monokai Pro', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#2d2a2e', bgDeep: '#221f22', paper: '#353136', raised: '#403e41',
      pink: '#ff6188', cyan: '#78dce8', yellow: '#ffd866', orange: '#fc9867',
      green: '#a9dc76', red: '#ff6188', purple: '#ab9df2',
      text: '#fcfcfa', muted: '#939293',
    },
  },
  {
    id: 'kanagawa', name: 'Kanagawa', group: 'Dark', mode: 'dark',
    decor: 'none', glow: false,
    palette: {
      bg: '#1f1f28', bgDeep: '#16161d', paper: '#2a2a37', raised: '#363646',
      pink: '#d27e99', cyan: '#7fb4ca', yellow: '#e6c384', orange: '#ff9e3b',
      green: '#98bb6c', red: '#ff5d62', purple: '#957fb8',
      text: '#dcd7ba', muted: '#a0a099',
    },
  },
  {
    id: 'ayumirage', name: 'Ayu Mirage', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#1f2430', bgDeep: '#191e28', paper: '#232834', raised: '#2b3140',
      pink: '#f28779', cyan: '#5ccfe6', yellow: '#ffd580', orange: '#ffa759',
      green: '#bae67e', red: '#ff5370', purple: '#d4bfff',
      text: '#cccac2', muted: '#8a9199',
    },
  },
  {
    id: 'everforest', name: 'Everforest Dark', group: 'Dark', mode: 'dark',
    decor: 'none', glow: false,
    palette: {
      bg: '#2d353b', bgDeep: '#232a2e', paper: '#343f44', raised: '#3d484d',
      pink: '#83c092', cyan: '#7fbbb3', yellow: '#dbbc7f', orange: '#e69875',
      green: '#a7c080', red: '#e67e80', purple: '#d699b6',
      text: '#d3c6aa', muted: '#a6b0a0',
    },
  },
  {
    id: 'nightowl', name: 'Night Owl', group: 'Dark', mode: 'dark',
    decor: 'none', glow: true,
    palette: {
      bg: '#011627', bgDeep: '#010e1a', paper: '#0b2942', raised: '#13324e',
      pink: '#ff5874', cyan: '#7fdbca', yellow: '#ecc48d', orange: '#f78c6c',
      green: '#addb67', red: '#ef5350', purple: '#c792ea',
      text: '#d6deeb', muted: '#86a0c2',
    },
  },

  // ------------------------------------------------------------- retro
  {
    id: 'winxp', scanlines: true, name: 'Windows XP', group: 'Retro', mode: 'light',
    decor: 'none', glow: false, chrome: 'win9x',
    font: `'Trebuchet MS', 'Segoe UI', Tahoma, sans-serif`,
    palette: {
      // Luna: the classic #ECE9D8 window face with the blue title bar.
      // yellow and purple darkened off Luna's bright gold / slate, which
      // washed out on the beige face (1.8:1 / 2.8:1).
      bg: '#ECE9D8', bgDeep: '#D4D0C8', paper: '#FFFFFF', raised: '#F1EFE2',
      pink: '#0A246A', cyan: '#316AC5', yellow: '#9e7b00', orange: '#D45B00',
      green: '#1E7B1E', red: '#C00000', purple: '#697eaf',
      text: '#000000', muted: '#5A5A5A',
    },
  },
  {
    id: 'win95', scanlines: true, name: 'Windows 95', group: 'Retro', mode: 'light',
    decor: 'none', glow: false, chrome: 'win9x',
    font: `'MS Sans Serif', 'Pixelated MS Sans Serif', Tahoma, sans-serif`,
    palette: {
      // The whole OS was three greys and a navy title bar. The system
      // olive / green / grey were deepened so they read on the #C0C0C0 face.
      bg: '#C0C0C0', bgDeep: '#A8A8A8', paper: '#FFFFFF', raised: '#DFDFDF',
      pink: '#000080', cyan: '#000080', yellow: '#666700', orange: '#804000',
      green: '#007100', red: '#800000', purple: '#646464',
      text: '#000000', muted: '#404040',
    },
  },

  // ------------------------------------------------------------- light
  {
    id: 'solarizedlight', name: 'Solarized Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#fdf6e3', bgDeep: '#eee8d5', paper: '#fffbf0', raised: '#eee8d5',
      // yellow and green deepened off Solarized's #b58900 / #859900, which
      // sat on the cream background (≈3.0:1) rather than above it.
      pink: '#d33682', cyan: '#268bd2', yellow: '#ab8100', orange: '#cb4b16',
      green: '#7c8f00', red: '#dc322f', purple: '#6c71c4',
      text: '#073642', muted: '#657b83',
    },
  },
  {
    id: 'githublight', name: 'GitHub Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    font: `'Segoe UI', -apple-system, BlinkMacSystemFont, Helvetica, Arial, sans-serif`,
    palette: {
      bg: '#ffffff', bgDeep: '#f6f8fa', paper: '#ffffff', raised: '#f6f8fa',
      pink: '#0969da', cyan: '#0550ae', yellow: '#9a6700', orange: '#bc4c00',
      green: '#1a7f37', red: '#cf222e', purple: '#8250df',
      text: '#1f2328', muted: '#656d76',
    },
  },
  {
    id: 'onelight', name: 'One Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#fafafa', bgDeep: '#eaeaeb', paper: '#ffffff', raised: '#f0f0f1',
      // muted, yellow and green nudged darker off One Light's originals,
      // which brushed the floor on the near-white surfaces.
      pink: '#a626a4', cyan: '#0184bc', yellow: '#b77d01', orange: '#d75f00',
      green: '#4d9a4c', red: '#e45649', purple: '#4078f2',
      text: '#383a42', muted: '#76777e',
    },
  },
  {
    id: 'gruvboxlight', name: 'Gruvbox Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#fbf1c7', bgDeep: '#f2e5bc', paper: '#f9f5d7', raised: '#ebdbb2',
      pink: '#8f3f71', cyan: '#076678', yellow: '#b57614', orange: '#af3a03',
      green: '#79740e', red: '#9d0006', purple: '#427b58',
      text: '#3c3836', muted: '#7c6f64',
    },
  },
  {
    id: 'latte', name: 'Catppuccin Latte', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#eff1f5', bgDeep: '#e6e9ef', paper: '#ffffff', raised: '#dce0e8',
      // Latte's accents are pastel-bright and failed on its own pale base
      // (2.3–3.0:1); each deepened in place, hue preserved.
      pink: '#e241b7', cyan: '#179299', yellow: '#b67418', orange: '#e45401',
      green: '#3b9428', red: '#d20f39', purple: '#8839ef',
      text: '#4c4f69', muted: '#6c6f85',
    },
  },
  {
    id: 'ayulight', name: 'Ayu Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#fafafa', bgDeep: '#ececec', paper: '#ffffff', raised: '#f2f3f4',
      pink: '#a37acc', cyan: '#1c8edf', yellow: '#a06f00', orange: '#c06014',
      green: '#6c8c00', red: '#e65050', purple: '#8a5fc0',
      text: '#5c6166', muted: '#707780',
    },
  },
  {
    id: 'everforestlight', name: 'Everforest Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#fdf6e3', bgDeep: '#f4f0d9', paper: '#fffbef', raised: '#f0ead2',
      pink: '#da50ae', cyan: '#3a94c5', yellow: '#ac7b00', orange: '#de630a',
      green: '#7b8d01', red: '#f7423e', purple: '#da50ae',
      text: '#5c6a72', muted: '#6b7a6a',
    },
  },
  {
    id: 'nordlight', name: 'Nord Light', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      // Snow Storm surfaces with Polar Night text and deepened Aurora accents.
      bg: '#eceff4', bgDeep: '#e5e9f0', paper: '#ffffff', raised: '#e5e9f0',
      pink: '#b14d86', cyan: '#5e81ac', yellow: '#96801f', orange: '#bd5d26',
      green: '#5a7f3c', red: '#b02b36', purple: '#8a5a86',
      text: '#2e3440', muted: '#4c566a',
    },
  },
  {
    id: 'tokyoday', name: 'Tokyo Day', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#e1e2e7', bgDeep: '#d4d6de', paper: '#e9e9ed', raised: '#c8cad6',
      pink: '#9854f1', cyan: '#007197', yellow: '#8c6c3e', orange: '#b15c00',
      green: '#587539', red: '#f00b4e', purple: '#65359d',
      text: '#343b58', muted: '#5466a8',
    },
  },
  {
    id: 'rosepinedawn', name: 'Rosé Pine Dawn', group: 'Light', mode: 'light',
    decor: 'none', glow: false,
    palette: {
      bg: '#faf4ed', bgDeep: '#f2e9e1', paper: '#fffaf3', raised: '#f4ede8',
      pink: '#cf6863', cyan: '#56949f', yellow: '#b07d14', orange: '#c76b29',
      green: '#618a3e', red: '#b4637a', purple: '#907aa9',
      text: '#575279', muted: '#797593',
    },
  },
]

export const DEFAULT_THEME = 'synthwave84'

/** The special "follow the operating system" selection. It is not a palette
 *  of its own: when chosen, the live theme is resolved from
 *  `prefers-color-scheme` to one of the two below, and re-resolved when the OS
 *  flips. See lib/appearance.tsx. */
export const SYSTEM = 'system'
/** What "match system" resolves to. Two clean, high-contrast neutrals rather
 *  than the loud signature default, so following the OS reads as an
 *  integration, not a surprise. */
export const SYSTEM_DARK = 'tokyonight'
export const SYSTEM_LIGHT = 'githublight'

export const byId = (id: string): ThemeDef =>
  THEMES.find((t) => t.id === id) ?? THEMES[0]
