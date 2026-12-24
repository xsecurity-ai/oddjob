import { useState } from 'react'
import {
  Alert, Autocomplete, Button, CircularProgress, Dialog, DialogActions, DialogContent,
  DialogTitle, Menu, MenuItem, Snackbar, TextField,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import DownloadIcon from '@mui/icons-material/FileDownloadOutlined'
import { ApiError } from '../lib/api'
import { parse } from '../lib/route'
import {
  csvText, exportApi, MAX_SERVER_ROWS, pdfBlob, saveFile,
  type ExportFormat, type ExportTable,
} from '../lib/tableExport'

const message = (e: unknown) => e instanceof Error ? e.message : String(e)
const fileName = (title: string, ext: string) =>
  `${title.replace(/[^A-Za-z0-9._-]+/g, '-') || 'table'}.${ext}`

function EmailDialog({ format, getTable, siteWide, onClose, onSent }: {
  format: ExportFormat
  siteWide?: boolean
  getTable: () => Promise<ExportTable>
  onClose: () => void
  onSent: (to: string) => void
}) {
  const project = siteWide ? null : parse(window.location.pathname).project
  const [to, setTo] = useState('')
  const [outside, setOutside] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const people = useQuery({
    queryKey: ['export-recipients', project, !!siteWide],
    queryFn: () => exportApi.recipients(project, siteWide),
  })
  const names = new Map((people.data?.items ?? []).map(p => [p.email, p.name]))

  const send = async (confirmed: boolean) => {
    setBusy(true); setError(null)
    try {
      const table = await getTable()
      if (table.rows.length > MAX_SERVER_ROWS[format]) {
        throw new Error(`${table.rows.length.toLocaleString()} rows is more than an emailed `
          + `${format.toUpperCase()} holds (${MAX_SERVER_ROWS[format].toLocaleString()}). Filter the table first.`)
      }
      await exportApi.email({ ...table, format, to: to.trim(), project, site_wide: !!siteWide, confirm_external: confirmed })
      onSent(to.trim())
    } catch (e) {
      // The server decides who is outside the project, and asks by refusing.
      if (e instanceof ApiError && e.status === 409) setOutside(true)
      else setError(message(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onClose={busy ? undefined : onClose} maxWidth="xs" fullWidth>
      <DialogTitle>Email {format.toUpperCase()}</DialogTitle>
      <DialogContent>
        <Autocomplete freeSolo options={[...names.keys()]} inputValue={to}
          onInputChange={(_, value) => { setTo(value); setOutside(false) }}
          renderOption={({ key, ...props }, email) => (
            <li key={key} {...props}>{names.get(email)} &lt;{email}&gt;</li>
          )}
          renderInput={params => <TextField {...params} autoFocus margin="dense" label="Send to"
            placeholder="Pick a person or type an address" />} />
        {outside && <Alert severity="warning" sx={{ mt: 1 }}>
          {to.trim()} is not {siteWide ? 'a site admin' : `part of ${project ? 'this project' : 'every project in this view'}`}. Send anyway?
        </Alert>}
        {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="contained" color={outside ? 'warning' : 'primary'}
          disabled={busy || !to.trim()} onClick={() => void send(outside)}
          startIcon={busy ? <CircularProgress size={14} /> : undefined}>
          {outside ? 'Send anyway' : 'Send'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** The Export button on every table: download or email, CSV or PDF. */
export function ExportMenu({ getTable, disabled, sx, siteWide }: {
  /** The rows belong to no project: site admins are the insiders. */
  siteWide?: boolean
  /** Every matching row, not only the page on screen. */
  getTable?: () => Promise<ExportTable>
  disabled?: boolean
  sx?: object
}) {
  const [at, setAt] = useState<HTMLElement | null>(null)
  const [email, setEmail] = useState<ExportFormat | null>(null)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<{ text: string; severity: 'success' | 'error' } | null>(null)

  const download = async (format: ExportFormat) => {
    if (!getTable) return
    setAt(null); setBusy(true)
    try {
      const table = await getTable()
      saveFile(fileName(table.title, format), format === 'pdf' ? await pdfBlob(table)
        : new Blob([csvText(table)], { type: 'text/csv;charset=utf-8' }))
    } catch (e) {
      setNote({ text: `Export failed: ${message(e)}`, severity: 'error' })
    } finally {
      setBusy(false)
    }
  }
  const mail = (format: ExportFormat) => { setAt(null); setEmail(format) }

  return <>
    <Button size="small" sx={sx} disabled={disabled || !getTable || busy} aria-haspopup="menu"
      startIcon={busy ? <CircularProgress size={14} /> : <DownloadIcon sx={{ fontSize: 16 }} />}
      onClick={e => setAt(e.currentTarget)}>
      Export
    </Button>
    {at && <Menu open anchorEl={at} onClose={() => setAt(null)}>
      <MenuItem onClick={() => void download('csv')}>CSV</MenuItem>
      <MenuItem onClick={() => void download('pdf')}>PDF</MenuItem>
      <MenuItem onClick={() => mail('csv')}>Email CSV…</MenuItem>
      <MenuItem onClick={() => mail('pdf')}>Email PDF…</MenuItem>
    </Menu>}
    {email && getTable && <EmailDialog format={email} getTable={getTable} siteWide={siteWide} onClose={() => setEmail(null)}
      onSent={to => { setEmail(null); setNote({ text: `Sent to ${to}`, severity: 'success' }) }} />}
    {note && <Snackbar open autoHideDuration={6000} onClose={() => setNote(null)}>
      <Alert severity={note.severity} onClose={() => setNote(null)}>{note.text}</Alert>
    </Snackbar>}
  </>
}
