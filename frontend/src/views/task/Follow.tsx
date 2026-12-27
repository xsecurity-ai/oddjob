import { useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { Box, Button } from '@mui/material'
import DownIcon from '@mui/icons-material/ArrowDownward'

/** A scrolling column that stays at its end as `mark` changes, unless the
 *  reader has scrolled up. */
export function Follow({ mark, children }: { mark: unknown; children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null)
  const [away, setAway] = useState(false)
  const end = () => { if (box.current) box.current.scrollTop = box.current.scrollHeight }
  // `away` is read, not watched: going away must not move anything.
  useLayoutEffect(() => { if (!away) end() }, [mark]) // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Box sx={{ flex: 1, minHeight: 0, position: 'relative', display: 'flex', flexDirection: 'column' }}>
      <Box ref={box} tabIndex={0} role="log" aria-label="Session" sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 1.5, pb: 1.5 }}
        onScroll={(e) => {
          const b = e.currentTarget
          setAway(b.scrollHeight - b.scrollTop - b.clientHeight > 60)
        }}>
        {children}
      </Box>
      {away && <Button size="small" variant="contained" startIcon={<DownIcon />}
        onClick={() => { setAway(false); end() }}
        sx={{ position: 'absolute', bottom: 8, right: 20 }}>Latest</Button>}
    </Box>
  )
}
