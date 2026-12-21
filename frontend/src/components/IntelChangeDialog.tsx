import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Stack, TextField, Typography } from '@mui/material'
import { INTEL_GUIDE, intelApi, intelConflict, intelDiff, intelFilePath, intelRoot, readIntelBody, type IntelChange, type IntelChanged, type IntelFile } from '../lib/intel'
import { IntelText } from './IntelText'

export type IntelAction =
  | { kind: 'create'; directory: string }
  | { kind: 'edit' | 'move' | 'remove'; file: IntelFile }
  | { kind: 'purge'; file: IntelFile & { file_id: number } }
  | { kind: 'restore'; file: IntelFile & { file_id: number }; revision: number; deleted: boolean; revisionPath: string }

const labels = { create: 'Create file', edit: 'Edit file', move: 'Move file', remove: 'Move file to trash',
  purge: 'Permanently purge file', restore: 'Restore revision' }

export function IntelChangeDialog({ action, target, project, onClose, onSaved }: {
  action: IntelAction; target: number; project: string; onClose: () => void
  onSaved: (changed?: IntelChanged, warnings?: string[]) => void
}) {
  const qc = useQueryClient()
  const root = intelRoot(target)
  const file = 'file' in action ? action.file : undefined
  const deleted = action.kind === 'purge' || (action.kind === 'restore' && action.deleted)
  const directoryPrefix = action.kind === 'create' ? action.directory.slice(root.length) : ''
  const [entry, setEntry] = useState(action.kind === 'create' ? directoryPrefix
    : (action.kind === 'restore' && action.deleted ? action.revisionPath : file!.path).slice(root.length))
  const [draft, setDraft] = useState<string>()
  const [base, setBase] = useState<string>()
  const [reason, setReason] = useState('')
  const [review, setReview] = useState(false)
  const [typed, setTyped] = useState('')
  const current = useQuery({
    queryKey: ['intel', 'action-base', project, target, file?.file_id, file?.version, file?.path],
    enabled: !!file && !deleted,
    queryFn: ({ signal }) => readIntelBody(file!.file_id ? { file_id: file!.file_id } : { path: file!.path }, project, undefined, signal),
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  const historical = useQuery({
    queryKey: ['intel', 'history-body', project, file?.file_id, action.kind === 'restore' && action.revision],
    enabled: action.kind === 'restore',
    queryFn: ({ signal }) => {
      if (action.kind !== 'restore') throw new Error('No revision selected.')
      return readIntelBody({ file_id: action.file.file_id }, project, action.revision, signal)
    },
  })
  const mutation = useMutation({
    mutationFn: async (change: IntelChange | 'purge') => {
      if (change === 'purge') {
        if (action.kind !== 'purge') throw new Error('No page selected for purge.')
        await intelApi.purge(target, action.file.file_id, project, action.file.version)
        return { changed: [], warnings: [] }
      }
      return intelApi.change(target, project, change, reason.trim() || undefined)
    },
    onSuccess: (result) => {
      void qc.invalidateQueries({ queryKey: ['intel'] })
      void qc.invalidateQueries({ queryKey: ['target-detail', project] })
      onSaved(result.changed?.[0], result.warnings)
    },
  })
  const data = current.data
  const editing = action.kind === 'edit' || action.kind === 'create'
  const text = draft ?? data?.body ?? ''
  const path = intelFilePath(root, entry)
  const reserved = entry.split('/')[0] === INTEL_GUIDE
  const invalidPath = !!entry && !path && (action.kind !== 'create' || entry !== directoryPrefix)
  const expected = base ?? file?.version ?? 'absent'
  const stale = !!data && (data.version !== expected || (base == null && data.path !== file?.path))
  const conflicted = intelConflict(mutation.error) || stale || intelConflict(current.error)
  const ready = action.kind === 'create' || deleted || !!data
  let change: IntelChange | 'purge' | undefined
  if (editing && (action.kind === 'edit' ? data?.path : path)) {
    change = { op: 'put', path: action.kind === 'edit' ? data!.path : path!, expected, body: text }
  } else if (action.kind === 'move' && path && path !== data?.path && data) {
    change = { op: 'move', path: data.path, destination: path, expected }
  } else if (action.kind === 'remove' && data) {
    change = { op: 'remove', path: data.path, expected }
  } else if (action.kind === 'restore' && path && historical.data) {
    change = { op: 'restore', file_id: action.file.file_id, revision: action.revision, destination: path, expected }
  } else if (action.kind === 'purge' && typed === 'PURGE') change = 'purge'

  const diff = intelDiff(data?.body ?? '', editing ? text : action.kind === 'remove' ? '' :
    action.kind === 'restore' ? historical.data?.body ?? '' : data?.body ?? '')
  return <Dialog open onClose={mutation.isPending ? undefined : onClose} fullWidth maxWidth="md">
    <DialogTitle>{labels[action.kind]}</DialogTitle>
    <DialogContent dividers>
      <Stack spacing={2}>
        {file && <Typography sx={{ overflowWrap: 'anywhere' }}>{file.path} · {expected}</Typography>}
        {!ready && !current.error && <Typography role="status">Reading full file…</Typography>}
        {(current.error || historical.error || mutation.error) && <Alert severity="error">
          {(current.error || historical.error || mutation.error)?.message}
        </Alert>}
        {conflicted && <Alert severity="warning">
          The file or destination changed. No change was applied. {action.kind === 'edit'
            ? 'Reload the latest version, then review and reconcile your draft before saving.'
            : 'Refresh the tree and reopen this operation to review its current version or choose a different destination.'}
        </Alert>}
        {conflicted && action.kind === 'edit' && <Button disabled={current.isFetching} onClick={async () => {
          setDraft(text)
          setReview(false)
          const latest = await current.refetch()
          if (!latest.error && latest.data) { setBase(latest.data.version); mutation.reset() }
        }}>Reload latest for comparison (keep draft)</Button>}
        {conflicted && action.kind !== 'edit' && <Button onClick={() => {
          void qc.invalidateQueries({ queryKey: ['intel'] })
          if (action.kind === 'create') setReview(false)
          else onClose()
        }}>{action.kind === 'create' ? 'Refresh tree and choose another path' : 'Refresh tree'}</Button>}
        {!review && (action.kind === 'create' || action.kind === 'move' || action.kind === 'restore') &&
          <TextField label="Path relative to intel/" autoFocus size="small" value={entry} onChange={(e) => {
            setEntry(e.target.value)
            if (intelConflict(mutation.error) && (action.kind === 'create' || action.kind === 'move' || action.kind === 'restore')) mutation.reset()
          }}
             error={invalidPath}
             helperText={reserved ? 'Root AGENTS.md is the application-owned guide, not a writable path.' : invalidPath
               ? 'Use ASCII letters, numbers, underscores, hyphens, and dots. Segments cannot start with a dot. Limit: 16 segments and 512 characters.'
               : 'Use a relative filename, with or without an extension. Use / for folders; folders are created when you save.'} />}
        {!review && editing && ready && <TextField label="File contents" multiline minRows={8} maxRows={24}
           value={text} onChange={(e) => setDraft(e.target.value)}
           helperText="Choose the text format that fits: JSON, CSV, configuration, plain source code, or Markdown. Update an existing file when it already covers the topic." />}
        {!review && action.kind !== 'purge' && <TextField size="small" label="Reason (optional)" value={reason}
          slotProps={{ htmlInput: { maxLength: 500 } }} onChange={(e) => setReason(e.target.value)} />}
        {action.kind === 'purge' && <>
          <Alert severity="error">Purge permanently removes this file and all of its revisions. This cannot be undone.</Alert>
          <TextField label="Type PURGE to confirm" value={typed} onChange={(e) => setTyped(e.target.value)} />
        </>}
        {review && action.kind !== 'purge' && <>
          {(action.kind === 'move' || action.kind === 'restore' || action.kind === 'create') &&
            <Typography sx={{ overflowWrap: 'anywhere' }}>Destination: {path}</Typography>}
          {action.kind === 'remove' && <Alert severity="warning">This removes the file from browsing and search. Its history is retained in trash.</Alert>}
          {action.kind === 'move' && <Alert severity="warning">The file ID remains the same, but links using the old path may break.</Alert>}
          {action.kind === 'restore' && <Typography>Restore revision {action.revision} as a new revision.</Typography>}
          {diff.removed.length > 0 || diff.added.length > 0 ? <Box sx={{ maxHeight: '42vh', overflow: 'auto' }}>
            <Typography variant="caption">Changes starting at line {diff.start}</Typography>
            {diff.removed.length > 0 && <Box sx={{ color: 'error.main' }}><IntelText text={diff.removed.map((l) => `− ${l}`).join('\n')} /></Box>}
            {diff.added.length > 0 && <Box sx={{ color: 'success.main' }}><IntelText text={diff.added.map((l) => `+ ${l}`).join('\n')} /></Box>}
          </Box> : <Typography color="text.secondary">No content changes.</Typography>}
        </>}
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button disabled={mutation.isPending} onClick={onClose}>Cancel</Button>
      {review && action.kind !== 'purge' && <Button disabled={mutation.isPending} onClick={() => setReview(false)}>Back to review inputs</Button>}
      <Button variant="contained" color={action.kind === 'remove' || action.kind === 'purge' ? 'error' : 'primary'}
        disabled={!change || !ready || conflicted || mutation.isPending || current.isFetching || !!current.error}
        onClick={() => {
          if (!change) return
          if (review || change === 'purge') mutation.mutate(change)
          else setReview(true)
        }}>{mutation.isPending ? 'Saving…' : review || action.kind === 'purge' ? labels[action.kind] : 'Review change'}</Button>
    </DialogActions>
  </Dialog>
}
