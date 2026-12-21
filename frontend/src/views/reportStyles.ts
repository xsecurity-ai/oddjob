// Report workspace sizes. Colours and typefaces come from the app theme.
export const TYPE = {
  micro: 10,
  label: 11,
  ui: 11,
  cell: 12,
  body: 13,
  title: 14,
} as const

export const ICON = { inline: 14, control: 16, heading: 18, feature: 20, hero: 40 } as const

export const iconSx = (role: keyof typeof ICON = 'control') => ({ fontSize: ICON[role] })
