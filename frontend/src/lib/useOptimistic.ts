/** The React face of `optimistic.ts`: read a control's value through
 *  its override, and run a change optimistically with failures sent to
 *  the app's notifier.
 *
 *      const opt = useOptimistic()
 *      const on = opt.value(`orders:${project}:kitchen_sink`, server.kitchen_sink)
 *      <Switch checked={on} onChange={(e) => opt.run({ key, next: e.target.checked,
 *        label: 'turn the kitchen sink on', send: () => api.updateProject(...),
 *        onSuccess: (p) => qc.setQueryData(['project', code], p) })} />
 *
 *  Every component that calls this re-renders when ANY override in the
 *  app changes. Overrides exist for the second or so a request is in
 *  flight and only while somebody is clicking, so that costs nothing in
 *  practice, and it is what lets a second component (the standing-orders
 *  count) see a flip made in the first without wiring between them.
 */
import { useSyncExternalStore } from 'react'
import { useNotify } from './notify'
import { optimisticStore, type GroupOutcome, type GroupRunOptions,
         type RunOptions, type RunOutcome } from './optimistic'

export interface Optimistic {
  value: <V>(key: string, server: V) => V
  pending: (key: string) => boolean
  overridden: (key: string) => boolean
  /** Changes whenever any override does. For a `useMemo` that builds
   *  cells reading `value()`: without it in the deps the memo would go
   *  on rendering the pre-click value. */
  version: number
  run: <V, R>(o: Omit<RunOptions<V, R>, 'notify'>) => Promise<RunOutcome>
  /** Several controls, one request, partial refusals rolled back
   *  individually. See `OptimisticStore.runGroup`. */
  runGroup: <V, R>(o: Omit<GroupRunOptions<V, R>, 'notify'>) => Promise<GroupOutcome>
}

export function useOptimistic(): Optimistic {
  const notify = useNotify()
  const version = useSyncExternalStore(optimisticStore.subscribe,
    optimisticStore.version, optimisticStore.version)
  return {
    value: (key, server) => optimisticStore.value(key, server),
    pending: (key) => optimisticStore.pending(key),
    overridden: (key) => optimisticStore.overridden(key),
    version,
    run: (o) => optimisticStore.run({ ...o, notify }),
    runGroup: (o) => optimisticStore.runGroup({ ...o, notify }),
  }
}
