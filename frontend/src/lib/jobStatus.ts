import type { Job } from './api'

/** Apart from the chip that shows one, so that the first load can name a
 *  status without its icons. */
export const JOB_STATUS: Record<Job['status'], string> = {
  queued: 'Queued', running: 'Running', sleeping: 'Sleeping',
  waiting_approval: 'Waiting approval', waiting_answer: 'Waiting for an answer', paused: 'Paused', completed: 'Completed',
  failed: 'Failed', cancelled: 'Cancelled',
}
export const JOB_ENDED = new Set<Job['status']>(['completed', 'failed', 'cancelled'])
