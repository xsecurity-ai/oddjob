import { req } from './api'

/** One in-scope host's coverage, mirroring backend `schemas.CoverageRow`. */
export interface CoverageRow {
  host: string
  /** "untouched" | "unscanned" | "clean" | "findings" -- see the
   *  three-state cell in CoverageView. */
  state: string
  intents: number
  facts: number
  findings: number
  last_fact_at: string | null
}

/** The coverage ledger for one project, from `GET /api/exploration/coverage`. */
export interface CoverageOut {
  total_in_scope: number
  tested: number
  untested: number
  rows: CoverageRow[]
  truncated: boolean
}

export const explorationApi = {
  coverage: (project: string) => req<CoverageOut>(
    `/api/exploration/coverage?${new URLSearchParams({ project })}`),
}
