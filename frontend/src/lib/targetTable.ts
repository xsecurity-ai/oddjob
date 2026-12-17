import { queryOptions } from '@tanstack/react-query'
import { api } from './api'
import { initialServerTable, type ServerQuery } from './useServerTable'

export const TARGET_TABS = ['scope', 'cloud', 'collateral'] as const
type TargetTab = typeof TARGET_TABS[number]

export const TARGET_TABLE = {
  sort: 'host', order: 'asc' as const, pageSize: 100,
  filterable: ['host', 'kind', 'geo_country', 'tag', 'ip_address', 'alive',
               'hacked', 'color', 'observed_waf', 'reachability'],
}

export function targetPageOptions(project: string | null, tab: TargetTab, query: ServerQuery) {
  return queryOptions({
    queryKey: ['targets', project, tab, query],
    queryFn: ({ signal }) => api.targetPage({
      project: project ?? undefined,
      q: query.q || undefined,
      sort: query.sort,
      order: query.order,
      cloud: tab === 'cloud',
      limit: query.pageSize,
      offset: query.page * query.pageSize,
      filters: query.filters || undefined,
      logic: query.logic,
    }, signal),
    enabled: !!project,
  })
}

export function firstTargetPage(project: string, tab?: string) {
  return targetPageOptions(project, tab === 'cloud' ? 'cloud' : 'scope',
    initialServerTable('targets', TARGET_TABLE).query)
}
