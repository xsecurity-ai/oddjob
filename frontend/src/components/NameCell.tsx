import { Box, Link } from '@mui/material'
import { neon } from '../theme'

/** A name to read, with the identifier that code and agents use under it.
 *  Both wrap: the row grows rather than cutting a name short. */
export function NameCell({ name, id, onOpen }: {
  name: string; id: string; onOpen: () => void
}) {
  return (
    <Box sx={{ whiteSpace: 'normal', overflowWrap: 'anywhere', minWidth: 0 }}>
      {/* A button, so a keyboard reaches what the row click does. */}
      <Link component="button" underline="hover"
        onClick={(e) => { e.stopPropagation(); onOpen() }}
        sx={{ textAlign: 'left', color: neon.cyan, font: 'inherit' }}>
        {name}
      </Link>
      <Box sx={{ fontFamily: `'Share Tech Mono', monospace`, fontSize: 11, color: neon.muted }}>
        {id}
      </Box>
    </Box>
  )
}

/** A sentence in a table, whole. */
export function WrapCell({ text }: { text: string }) {
  return <Box sx={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{text}</Box>
}
