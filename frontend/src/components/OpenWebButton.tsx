import { useState } from 'react'
import {
  CircularProgress, IconButton, ListItemText, Menu, MenuItem, Tooltip, Typography,
} from '@mui/material'
import OpenInNewIcon from '@mui/icons-material/OpenInNew'
import { api, type WebOrigin } from '../lib/api'
import { neon } from '../theme'

/* --------------------------------------------------------------------------
   Open a target's web server in a new tab, from the Targets grid.

   Shown only where there is web (pages recorded, or an open web
   service). One web server opens straight away; several give a short
   menu of `scheme://host:port/` to choose from. Asked for on click rather
   than carried on every row, so a page of 100 targets costs nothing extra.
   -------------------------------------------------------------------------- */

const openTab = (url: string) => window.open(url, '_blank', 'noopener,noreferrer')

export function OpenWebButton({ project, host }: { project: string; host: string }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const [origins, setOrigins] = useState<WebOrigin[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const click = async (el: HTMLElement) => {
    setBusy(true); setError(null)
    try {
      const o = await api.webOrigins(project, host)
      if (o.length === 1) { openTab(o[0].url); return }
      setOrigins(o); setAnchor(el)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally { setBusy(false) }
  }

  return (
    <>
      <Tooltip title={error ?? 'Open the web server in a new tab'}>
        <IconButton size="small" aria-label="open web"
          onClick={(e) => { e.stopPropagation(); void click(e.currentTarget) }}
          sx={{ p: 0.25, color: error ? neon.red : neon.cyan, flexShrink: 0 }}>
          {busy ? <CircularProgress size={12} sx={{ color: neon.cyan }} />
                : <OpenInNewIcon sx={{ fontSize: 14 }} />}
        </IconButton>
      </Tooltip>
      <Menu open={!!anchor} anchorEl={anchor} onClose={() => setAnchor(null)}
        onClick={(e) => e.stopPropagation()}>
        {origins?.length === 0 && (
          <MenuItem disabled><Typography sx={{ fontSize: 12 }}>
            No web server found on {host}</Typography></MenuItem>
        )}
        {origins?.map((o) => (
          <MenuItem key={o.url} dense
            onClick={() => { setAnchor(null); openTab(o.url) }}>
            <ListItemText
              primary={o.url}
              secondary={[
                o.status_code ? String(o.status_code) : null,
                o.title,
                o.pages ? `${o.pages} page${o.pages === 1 ? '' : 's'}` : 'not crawled',
              ].filter(Boolean).join(' · ')}
              slotProps={{
                primary: { sx: { fontSize: 12.5, fontFamily: 'monospace' } },
                secondary: { sx: { fontSize: 11 } },
              }} />
          </MenuItem>
        ))}
      </Menu>
    </>
  )
}
