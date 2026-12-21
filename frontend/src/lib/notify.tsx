/** One place the app says that something it did in the background
 *  failed.
 *
 *  Views grew their own Snackbars one at a time (Targets, Web, the task
 *  queue menu), each with its own state and its own idea of how long a
 *  message stays. Optimistic toggles made a shared one necessary: the
 *  control that failed may be in a dialog that has since closed, or a
 *  table row that re-rendered, so the alert cannot belong to the
 *  control. It belongs to the app.
 *
 *  Messages queue rather than replace each other. Two toggles failing
 *  together (the server went away) are two facts, and the second
 *  overwriting the first would hide which control was put back.
 *  Errors stay until dismissed or for twelve seconds — long enough to
 *  read a server's reason — everything else for six.
 */
import { createContext, useCallback, useContext, useState,
         type ReactNode } from 'react'
import { Alert, Snackbar } from '@mui/material'
import type { Notify, NoticeSeverity } from './optimistic'

interface Notice { id: number; severity: NoticeSeverity; message: string }

const Ctx = createContext<Notify | null>(null)

let nextId = 0

export function NotifyProvider({ children }: { children: ReactNode }) {
  const [queue, setQueue] = useState<Notice[]>([])
  const notify = useCallback<Notify>((n) => {
    setQueue((q) => [...q, { id: ++nextId, ...n }])
  }, [])
  const current = queue[0]
  const dismiss = () => setQueue((q) => q.slice(1))
  return (
    <Ctx.Provider value={notify}>
      {children}
      {current && (
        <Snackbar key={current.id} open
          autoHideDuration={current.severity === 'error' ? 12_000 : 6_000}
          onClose={(_, reason) => { if (reason !== 'clickaway') dismiss() }}
          anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}>
          <Alert severity={current.severity} variant="filled"
            onClose={dismiss} data-notice={current.severity}
            sx={{ fontSize: 12.5, maxWidth: 640 }}>
            {current.message}
            {queue.length > 1 ? ` (+${queue.length - 1} more)` : ''}
          </Alert>
        </Snackbar>
      )}
    </Ctx.Provider>
  )
}

/** The app's notifier. Outside a provider (a test rendering one
 *  component bare) it falls back to the console rather than throwing:
 *  a failure is still reported somewhere, and the component still
 *  renders. */
export function useNotify(): Notify {
  const n = useContext(Ctx)
  return n ?? fallback
}

const fallback: Notify = ({ severity, message }) => {
  console.error(`[${severity}] ${message}`)
}
