import { Chip, Tooltip } from '@mui/material'
import type { SvgIconComponent } from '@mui/icons-material'
import CancelIcon from '@mui/icons-material/CancelOutlined'
import DoneIcon from '@mui/icons-material/CheckCircleOutlined'
import ErrorIcon from '@mui/icons-material/ErrorOutlined'
import QueuedIcon from '@mui/icons-material/HourglassEmpty'
import SleepIcon from '@mui/icons-material/BedtimeOutlined'
import HeldIcon from '@mui/icons-material/PanToolOutlined'
import PauseIcon from '@mui/icons-material/PauseCircleOutlined'
import RunIcon from '@mui/icons-material/PlayCircleOutlined'
import type { Job } from '../lib/api'
import { neon } from '../theme'

type Status = Job['status']

export const JOB_STATUS: Record<Status, string> = {
  queued: 'Queued', running: 'Running', sleeping: 'Sleeping',
  waiting_approval: 'Waiting approval', paused: 'Paused', completed: 'Completed',
  failed: 'Failed', cancelled: 'Cancelled',
}
export const JOB_ENDED = new Set<Status>(['completed', 'failed', 'cancelled'])

const ICON: Record<Status, SvgIconComponent> = {
  queued: QueuedIcon, running: RunIcon, sleeping: SleepIcon, waiting_approval: HeldIcon,
  paused: PauseIcon, completed: DoneIcon, failed: ErrorIcon, cancelled: CancelIcon,
}
// Read when drawn: `neon` changes with the theme.
const color = (s: Status) => ({
  queued: neon.muted, running: neon.cyan, sleeping: neon.purple, waiting_approval: neon.yellow,
  paused: neon.yellow, completed: neon.green, failed: neon.red, cancelled: neon.muted,
})[s]

export function JobStatus({ status }: { status: Status }) {
  return <Chip size="small" variant="outlined" label={JOB_STATUS[status]}
    sx={{ color: color(status), borderColor: color(status) }} />
}

export function JobStatusIcon({ status }: { status: Status }) {
  const Icon = ICON[status]
  return <Tooltip title={JOB_STATUS[status]}>
    <Icon role="img" aria-label={JOB_STATUS[status]} sx={{ fontSize: 17, color: color(status) }} />
  </Tooltip>
}
