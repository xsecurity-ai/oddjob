import { useState, type ReactNode } from 'react'
import { Box, Link } from '@mui/material'

/** Long content cut to `lines`, with a button for the rest. */
export function Clamp({ text, lines, over, children }: {
  text: string
  lines: number
  /** Characters it takes to be called long. */
  over: number
  children?: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const long = text.length > over || text.split('\n').length > lines
  return <>
    <Box sx={{ whiteSpace: children ? undefined : 'pre-wrap', wordBreak: 'break-word',
               ...(long && !open ? { maxHeight: `${lines * 1.55}em`, overflow: 'hidden' } : {}),
               ...(open ? { maxHeight: '60vh', overflow: 'auto' } : {}) }}>
      {children ?? text}
    </Box>
    {long && <Link component="button" underline="hover" sx={{ fontSize: 11.5 }}
      aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Show less' : 'Show all'}</Link>}
  </>
}
