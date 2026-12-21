import { useId, useState } from 'react'
import { Alert, Box, Button, Divider, Popover, Stack, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type TargetReachability } from '../lib/api'
import { armedItems, withFieldCondition } from '../lib/columns'
import type { ServerTable } from '../lib/useServerTable'
import { REACHABILITY } from '../lib/waf'

const STATES = ['reachable', 'partial', 'blocked', 'unknown'] as const

export function WafSummary({ project, table }: { project: string; table: ServerTable }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const id = useId()
  const { data, isError } = useQuery({
    queryKey: ['target-waf-summary', project],
    queryFn: () => api.targetWafSummary(project),
    enabled: !!anchor,
    staleTime: 0,
  })
  const filters = armedItems(table.filterModel)
  const reachabilityFilters = filters.filter((item) => item.field === 'reachability')
  const [current] = reachabilityFilters
  const active = reachabilityFilters.length === 1 && ['is', 'equals'].includes(current.operator)
    ? current.value : null

  function filterBy(state?: TargetReachability) {
    const model = {
      ...table.filterModel,
      items: table.filterModel.items.filter((item) => item.field !== 'reachability'),
    }
    table.setFilterModel(state ? withFieldCondition(model, 'reachability', 'is', state) : model)
    setAnchor(null)
  }

  return (
    <>
      <Button size="small" variant="outlined" aria-haspopup="dialog"
        aria-expanded={!!anchor} aria-controls={anchor ? id : undefined}
        onClick={(event) => setAnchor(event.currentTarget)}>
        WAF overview
      </Button>
      <Popover open={!!anchor} anchorEl={anchor} onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
        slotProps={{ paper: { id, role: 'dialog', 'aria-labelledby': `${id}-title`,
          sx: { width: 345, p: 2 } } }}>
        <Stack spacing={1.25}>
          <Typography id={`${id}-title`} component="h2" variant="subtitle2">WAF overview</Typography>
          <Typography variant="body2" color="text.secondary">
            Whole project inventory, including Cloud and shared targets. Counts reflect saved observations.
            Reachability and product are recorded separately; a target can be both Unknown and have no product recorded.
          </Typography>
          {isError ? <Alert severity="error">Could not load project counts.</Alert>
            : !data && <Typography variant="body2" role="status">Loading project counts…</Typography>}
          <Divider />
          <Typography component="h3" variant="subtitle2">Application reachability</Typography>
          <Typography variant="body2" color="text.secondary">
            Choose a state to filter the In Scope table. Other filters still apply
            {filters.some((item) => item.field !== 'reachability')
              ? ` using ${table.query.logic.toUpperCase()} logic.` : '.'}
          </Typography>
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 1 }}>
            {STATES.map((state) => (
              <Button key={state} size="small" variant={active === state ? 'contained' : 'outlined'}
                aria-pressed={active === state} onClick={() => filterBy(state)}>
                {REACHABILITY[state].label}{data && ` (${data.reachability[state].toLocaleString()})`}
              </Button>
            ))}
          </Box>
          {reachabilityFilters.length > 0 && (
            <Button size="small" sx={{ alignSelf: 'start' }} onClick={() => filterBy()}>
              Clear reachability filter
            </Button>
          )}
          {data && <>
            <Divider />
            <Typography component="h3" variant="subtitle2">Recorded WAF products or signatures</Typography>
            <Box component="ul" sx={{ m: 0, p: 0, listStyle: 'none', maxHeight: 200, overflow: 'auto' }}>
              {[...data.products, { product: null, count: data.no_product }].map(
                ({ product, count }) => (
                  <Box component="li" key={product === null ? 'unrecorded' : `saved:${product}`}
                    sx={{ display: 'flex', justifyContent: 'space-between', gap: 1, overflowWrap: 'anywhere' }}>
                    <Typography variant="body2">{product ?? 'No product recorded'}</Typography>
                    <Typography variant="body2">{count.toLocaleString()}</Typography>
                  </Box>
                ))}
            </Box>
          </>}
        </Stack>
      </Popover>
    </>
  )
}
