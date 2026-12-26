import { useState } from 'react'
import {
  Alert, Box, CircularProgress, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  ToggleButton, ToggleButtonGroup, Typography,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { req } from '../lib/api'
import { neon } from '../theme'

// Severity is a status scale; every slice is also named and counted beside it.
const SEVERITIES = [['critical', '#d03b3b'], ['high', '#ec835a'], ['medium', '#fab219'],
                    ['low', '#3987e5'], ['info', '#8a8f98']] as const
const INPUT = '#3987e5', OUTPUT = '#d95926'

export interface Host { host: string; critical: number; high: number; medium: number }

const whole = (n: number) => n.toLocaleString()

/** Confirmed findings by severity, and the hosts carrying the worst of them. */
export function FindingCharts({ confirmed, hosts }: {
  confirmed: Record<string, number>; hosts: Host[] }) {
  const slices = SEVERITIES.map(([name, color]) => ({ name, color, n: confirmed[name] ?? 0 }))
  const total = slices.reduce((sum, s) => sum + s.n, 0)
  return (
    <Box sx={{ display: 'grid', gap: 3, mb: 3,
               gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' } }}>
      <Box>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>True positives by severity</Typography>
        {!total ? <Typography color="text.secondary">Nothing confirmed yet.</Typography> : (
          <Stack direction="row" spacing={3} sx={{ alignItems: 'center' }}>
            <svg width={180} height={180} viewBox="-1 -1 2 2" role="img"
              aria-label={slices.map((s) => `${s.n} ${s.name}`).join(', ')}>
              {slices.map((s, i) => {
                if (!s.n) return null
                if (s.n === total) {
                  return <circle key={s.name} r={1} fill={s.color}><title>{s.name}: {s.n}</title></circle>
                }
                const before = slices.slice(0, i).reduce((sum, x) => sum + x.n, 0)
                const point = (part: number) => {
                  const a = (part / total) * 2 * Math.PI - Math.PI / 2
                  return `${Math.cos(a)} ${Math.sin(a)}`
                }
                return (
                  <path key={s.name} fill={s.color} stroke="var(--mui-palette-background-paper, #111)"
                    strokeWidth={0.02}
                    d={`M0 0 L${point(before)} A1 1 0 ${s.n > total / 2 ? 1 : 0} 1 ${point(before + s.n)}Z`}>
                    <title>{s.name}: {s.n}</title>
                  </path>
                )
              })}
            </svg>
            <Stack spacing={0.5}>
              {slices.map((s) => (
                <Stack key={s.name} direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                  <Box sx={{ width: 10, height: 10, borderRadius: '2px', bgcolor: s.color }} />
                  <Typography variant="body2">{s.name}: {whole(s.n)}</Typography>
                </Stack>
              ))}
            </Stack>
          </Stack>
        )}
      </Box>
      <Box>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>Top 5 hosts, true positives</Typography>
        {!hosts.length ? <Typography color="text.secondary">Nothing confirmed yet.</Typography> : (
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>Host</TableCell><TableCell align="right">Critical</TableCell>
              <TableCell align="right">High</TableCell><TableCell align="right">Medium</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {hosts.map((h) => (
                <TableRow key={h.host}>
                  <TableCell sx={{ wordBreak: 'break-all' }}>{h.host}</TableCell>
                  <TableCell align="right">{h.critical}</TableCell>
                  <TableCell align="right">{h.high}</TableCell>
                  <TableCell align="right">{h.medium}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Box>
    </Box>
  )
}

type Bucket = 'day' | 'hour' | 'minute'
interface Step { at: string; prompt: number; completion: number; cache_read: number
  calls: number }
const RANGE: Record<Bucket, string> = {
  day: 'last 30 days', hour: 'last 48 hours', minute: 'last 3 hours' }

const label = (at: string, bucket: Bucket) => {
  const d = new Date(at)
  return bucket === 'day' ? d.toLocaleDateString(undefined, { timeZone: 'UTC' })
    : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit',
                                    minute: '2-digit' })
}

/** Model tokens over time: stacked bars, with the same numbers in a table. */
export function TokenSeries({ project }: { project: string | null }) {
  const [bucket, setBucket] = useState<Bucket>('day')
  const q = useQuery({
    queryKey: ['overview-usage', project, bucket], refetchInterval: 30_000,
    queryFn: () => req<Step[]>(`/api/overview/usage?bucket=${bucket}`
      + (project ? `&project=${encodeURIComponent(project)}` : '')),
  })
  if (q.error) return <Alert severity="error">{(q.error as Error).message}</Alert>
  const steps = q.data ?? []
  const peak = Math.max(1, ...steps.map((s) => s.prompt + s.completion))
  const W = 1000, H = 220, step = W / Math.max(1, steps.length)
  const used = steps.filter((s) => s.calls).reverse()
  return (
    <Box>
      <Stack direction="row" spacing={2} sx={{ alignItems: 'center', mb: 1, flexWrap: 'wrap' }}>
        <ToggleButtonGroup size="small" exclusive value={bucket}
          onChange={(_, v: Bucket | null) => v && setBucket(v)}>
          <ToggleButton value="day">Day</ToggleButton>
          <ToggleButton value="hour">Hour</ToggleButton>
          <ToggleButton value="minute">Minute</ToggleButton>
        </ToggleButtonGroup>
        <Typography variant="caption" color="text.secondary">{RANGE[bucket]}</Typography>
        {([['Input', INPUT], ['Output', OUTPUT]] as const).map(([name, color]) => (
          <Stack key={name} direction="row" spacing={0.7} sx={{ alignItems: 'center' }}>
            <Box sx={{ width: 10, height: 10, borderRadius: '2px', bgcolor: color }} />
            <Typography variant="caption">{name}</Typography>
          </Stack>
        ))}
      </Stack>
      {!q.data ? <CircularProgress aria-label="Loading usage" /> : (
        <>
          <Typography variant="caption" color="text.secondary">peak {whole(peak)} tokens</Typography>
          <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none"
            role="img" aria-label={`Tokens per ${bucket}; the table below has the numbers`}>
            <line x1={0} x2={W} y1={H - 0.5} y2={H - 0.5} stroke={neon.muted} strokeWidth={1} />
            {steps.map((s, i) => {
              const input = (s.prompt / peak) * (H - 4), output = (s.completion / peak) * (H - 4)
              const width = Math.max(1, step - 2)
              return (
                <g key={s.at}>
                  <rect x={i * step} y={H - input} width={width} height={input} fill={INPUT} />
                  <rect x={i * step} y={H - input - output - (output ? 1 : 0)} width={width}
                    height={output} fill={OUTPUT} />
                  {/* The whole column answers the pointer, not only the bar. */}
                  <rect x={i * step} y={0} width={step} height={H} fill="transparent">
                    <title>{`${label(s.at, bucket)}\n${whole(s.prompt)} input\n${
                      whole(s.completion)} output\n${s.calls} calls`}</title>
                  </rect>
                </g>
              )
            })}
          </svg>
          {steps.length > 0 && (
            <Stack direction="row" sx={{ justifyContent: 'space-between', mb: 2 }}>
              <Typography variant="caption">{label(steps[0].at, bucket)}</Typography>
              <Typography variant="caption">{label(steps[steps.length - 1].at, bucket)}</Typography>
            </Stack>
          )}
          {!used.length ? <Typography color="text.secondary">No model calls recorded.</Typography> : (
            <Table size="small">
              <TableHead><TableRow>
                {['When', 'Calls', 'Input', 'Output', 'Cache read'].map((h) =>
                  <TableCell key={h}>{h}</TableCell>)}
              </TableRow></TableHead>
              <TableBody>
                {used.map((s) => (
                  <TableRow key={s.at}>
                    <TableCell>{label(s.at, bucket)}</TableCell><TableCell>{s.calls}</TableCell>
                    <TableCell>{whole(s.prompt)}</TableCell>
                    <TableCell>{whole(s.completion)}</TableCell>
                    <TableCell>{whole(s.cache_read)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </>
      )}
    </Box>
  )
}
