import { useEffect, useMemo, useState } from 'react'
import { Box, Button, Chip, CircularProgress, MenuItem, Select, Stack, Tab, Tabs, Tooltip, TextField, alpha } from '@mui/material'
import ScienceIcon from '@mui/icons-material/Science'
import VisibilityIcon from '@mui/icons-material/Visibility'
import type { ColumnDef } from '../lib/columns'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Vuln } from '../lib/api'
import { DataTable } from '../components/DataTable'
import { ImportReportButton } from '../components/ImportReportButton'
import { useHostModal } from '../components/HostModal'
import { VulnModal } from '../components/VulnModal'
import { PocModal } from '../components/PocModal'
import { SEVERITY_COLOR as SEV_COLOR } from '../lib/severity'
import { TRIAGE, TRIAGE_COLOR } from '../lib/triage'
import { SECRET_VALIDATION, SECRET_VALIDATION_COLOR,
         SECRET_VALIDATION_LABEL } from '../lib/secretValidation'
import {
  VERIFICATION, VERIFICATION_COLOR, VERIFICATION_LABEL,
} from '../lib/verification'
import { parse, push, replace, useExpand, useRouteFinding, useRouteId,
         useRouteParam, useTab } from '../lib/route'
import { useServerTable } from '../lib/useServerTable'
import {
  LIFECYCLE, LIFECYCLE_COLOR, LIFECYCLE_LABEL, LIFECYCLE_RANK,
  POC_COLOR, POC_STATES,
} from '../lib/lifecycle'
import { useAuth } from '../lib/auth'
import { AutoPocButton } from '../components/AutoPocButton'
import { SecretsPanel } from '../components/SecretsPanel'
import { useMarkTriage, useSetSeverity } from '../components/TriageButtons'
import { useOptimistic } from '../lib/useOptimistic'
import { triageKey } from '../lib/triage'
import { severityKey } from '../lib/severity'
import { VulnsByTarget, VulnsByTitle } from '../components/VulnRollupPanel'
import { LifecycleStrip } from '../components/LifecycleStrip'
import { neon, glow, TAB_SX } from '../theme'

/** Module-level so the stored-choice hook gets a stable reference,
 *  and so the validated set and the rendered tabs cannot drift. */
const VULN_TABS = ['all', 'by-target', 'by-vuln', 'secrets',
                   'secrets-by-type'] as const


export function VulnsView({ project }: { project: string | null }) {
  const { open } = useHostModal()
  // Which tab you were on survives a reload. Refreshing on Secrets
  // and landing back on All means re-finding your place every time
  // the page reloads, which on a long triage is most of the session.
  // The tab lives in the URL rather than localStorage: a pasted link
  // has to land on the reading it names, and localStorage cannot say
  // that. A hand-edited or stale value naming a tab that no longer
  // exists falls back to `all` -- never an empty pane.
  const [tab] = useTab(VULN_TABS, 'all', useRouteParam('tab'))
  // Switching tabs drops what belonged to the OLD tab: its expanded row
  // (a hostname means nothing on By Vuln), its filters (`host` is not
  // a field the secrets list accepts) and any window open on top of it.
  // Each tab's table then writes its own filters back as it mounts, so
  // the bar still describes exactly what is on screen.
  const setTab = (t: (typeof VULN_TABS)[number]) => {
    const r = parse(window.location.pathname, window.location.search)
    replace({ ...r, tab: t, expand: undefined, filter: undefined,
              logic: undefined, secret: undefined, poc: undefined,
              finding: undefined })
  }
  // The finding being read lives in the URL, not in this component.
  //
  // `?finding=1234` on top of whatever path is showing, so a finding
  // can be linked to, reloaded and closed with Back -- and so opening
  // one from the grid and opening one from a pasted link are the same
  // operation rather than two that have to be kept in step.
  const detail = useRouteFinding()
  // The row expanded in a rollup, on top of the tab. Same presence-is-
  // -the-signal shape as `?finding=`: closing it drops the key rather
  // than leaving an empty value behind.
  const [expand, setExpand] = useExpand(useRouteParam('expand'))
  const setDetail = (id: number | null) => {
    const r = parse(window.location.pathname, window.location.search)
    if (id) r.finding = id
    else delete r.finding
    push(r)
  }
  // The proof being read, separate from the finding being read: the
  // PoC chip opens the script without opening the finding behind it.
  // In the URL as `?poc=` (the key route.ts already reserved for it),
  // so a proof can be linked to like a finding. The title is a nicety
  // the chip knows and a pasted link does not; the modal falls back to
  // the proof's own.
  const [pocId, setPocId] = useRouteId('poc')
  const [pocTitle, setPocTitle] = useState<string | undefined>(undefined)
  const [selected, setSelected] = useState<number[]>([])
  // Named back by the server rather than silently skipped.
  const [refused, setRefused] = useState(0)
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  // Paged, sorted and filtered in the database.
  //
  // This asked for `limit: 100000` and let the browser do the rest --
  // 30,207 rows and 67.3 MB on this engagement, against 0.4 MB for a
  // page. The payload was the visible half of it; the quieter half was
  // that the grid's own ranking only ever ordered the rows it had been
  // handed, so "severity, worst first" meant worst of whatever was
  // loaded. Both ranks are SQL now, so the order describes the
  // project rather than the page.
  const table = useServerTable('vulns', {
    sort: 'severity', order: 'asc', pageSize: 100,
    // Must match FILTERABLE on /api/vulns. A column left out here is
    // shown but not offered in the filter panel, which is better than
    // offering a filter the server rejects.
    filterable: ['host', 'project_code', 'title', 'severity', 'status',
                 'port', 'updated_at', 'created_at', 'triage',
                 'external_id', 'poc_state', 'description',
                 'severity_name', 'verification_status',
                 'secret_validation'],
    // Filters ride in the URL so a link reopens the same narrowed list.
    url: true,
  })

  const { data, isLoading, error } = useQuery({
    queryKey: ['vulns', project, table.query],
    queryFn: () => api.vulnPage({
      project: project ?? undefined,
      q: table.query.q || undefined,
      sort: table.query.sort,
      order: table.query.order,
      filters: table.query.filters || undefined,
      logic: table.query.logic,
      limit: table.query.pageSize,
      offset: table.query.page * table.query.pageSize,
    }),
  })

  // The count the footer pages against. The hook cannot know it --
  // only the response does -- so it has to be handed back, and
  // without this the table reports nothing to page through and the
  // second page is unreachable.
  //
  // Destructured because these are `useState` setters underneath and
  // so are stable for the life of the component, which makes them
  // honest dependencies.
  const { setTotal, setPage } = table
  useEffect(() => { setTotal(data?.total ?? 0) }, [setTotal, data?.total])
  // A different project is a different result set, so page 7 of the
  // old one means nothing.
  useEffect(() => { setPage(0) }, [setPage, project])

  // Triage, optimistically (#552): the row's select and the bulk "Mark
  // N selected" both move at once and save after. The selection can
  // span projects when no project is chosen, so the server checks
  // permission per finding; what it refuses is put back and named in
  // one alert, rather than silently skipped.
  const markTriage = useMarkTriage()
  const setSeverity = useSetSeverity()
  const opt = useOptimistic()
  const optVersion = opt.version

  // Bulk verification. The same per-finding permission model as triage,
  // with `verified` enforced server-side -- the supported findings land
  // and the rest come back in `unsupported` rather than refusing the
  // batch. A note is shown because "marked 2 of 5 verified" is the whole
  // point and a silent partial would read as broken.
  const [verifyNote, setVerifyNote] = useState<string | null>(null)
  const verifyBulk = useMutation({
    mutationFn: ({ ids, status }: { ids: number[]; status: string }) =>
      api.setVerificationBulk(ids, { status }),
    onSuccess: (r) => {
      setRefused(r.refused?.length ?? 0)
      setVerifyNote(r.note || null)
      void qc.invalidateQueries({ queryKey: ['vulns'] })
    },
  })

  // Memoised, and the dependencies are deliberately VALUES.
  //
  // A fresh array every render means every memo inside TableGrid that
  // is keyed on `columns` recomputes, and TanStack rebuilds its
  // column model from them — on every keystroke in the search box and
  // every unrelated state change in this view.
  //
  // The triage and severity setters are not dependencies: they are new
  // closures each render over things that do not change (the query
  // client and the one optimistic store), so depending on them would
  // rebuild the array every time and buy nothing. What the cells read
  // that DOES change is the store's overrides, and `optVersion` stands
  // for those.
  // `open` and `canWrite` come from contexts that memoise their
  // value, so they are stable too — the memo is worthless if they
  // are not, which is worth checking before copying this elsewhere.
  // "Prove" on a row with no proof yet: the server writes the template
  // AND queues it for validation in one call. The button shows a
  // spinner while the model is writing, and when the response comes
  // back the table re-fetches so the chip becomes "Reveal Proof".
  const [proving, setProving] = useState<number | null>(null)
  const proveMut = useMutation({
    mutationFn: (vulnId: number) => api.buildPoc(project!, vulnId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['vulns'] })
    },
    onSettled: () => setProving(null),
  })

  const columns: ColumnDef<Vuln>[] = useMemo(() => [
    {
      field: 'severity', headerName: 'Severity', width: 112,
      type: 'singleSelect',
      valueOptions: ['critical', 'high', 'medium', 'low', 'info'],
      // No `sortComparator`. The database ranks this now -- see
      // `_SEV_RANK` in routers/findings.py -- and a comparator here
      // would re-sort the one page it was handed, which is how "worst
      // first" came to mean "worst of these hundred".
      renderCell: (p) => {
        const id = Number((p.row as { id: number }).id)
        // Through the override, so a pick shows before the save lands.
        const shownSev = opt.value(severityKey(id), String(p.value ?? 'info'))
        const c = SEV_COLOR[shownSev] ?? neon.muted
        return (
          <Select size="small" variant="standard" disableUnderline
            value={shownSev}
            disabled={!canWrite(project)}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => void setSeverity(id, e.target.value)}
            sx={{
              fontSize: 10, letterSpacing: '0.08em', textTransform: 'uppercase',
              color: c, fontWeight: 700,
              '& .MuiSelect-select': { py: 0 },
            }}>
            {(['critical', 'high', 'medium', 'low', 'info'] as const).map((s) => (
              <MenuItem key={s} value={s}
                sx={{ fontSize: 11, color: SEV_COLOR[s] }}>{s}</MenuItem>
            ))}
          </Select>
        )
      },
    },
    {
      field: 'host', headerName: 'Host', flex: 1, minWidth: 210,
      renderCell: (p) => (
        <Box
          onClick={() => open(p.row.project_code, p.row.host)}
          sx={{
            // Ellipsis like `title` below, which had it and this did
            // not. A flex column holding names of very different
            // lengths is exactly where a missing one shows.
            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
            color: neon.pink, textShadow: glow(neon.pink, 0.35), fontWeight: 600,
            cursor: 'pointer', '&:hover': { textShadow: glow(neon.pink, 1) },
          }}
          title={String(p.value ?? '')}
        >{p.value}</Box>
      ),
    },
    {
      field: 'title', headerName: 'Title', flex: 3, minWidth: 320,
      // The detail, the fix and the list of affected hosts do not fit
      // in a cell, and "where else is this?" is the first question
      // anyone has in front of a finding.
      renderCell: (p) => (
        <Box
          onClick={(e) => { e.stopPropagation(); setDetail(p.row.id) }}
          sx={{
            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
            cursor: 'pointer', color: neon.text,
            '&:hover': { color: neon.cyan, textShadow: glow(neon.cyan, 0.5) },
          }}
          title="Show the full finding">
          {p.value}
        </Box>
      ),
    },
    {
      // What the last scan SAW, as distinct from Status (what has
      // been done about it) and Triage (what a person concluded).
      // Three different questions, and this is the one nothing could
      // answer before: a finding from March sat at `open` for ever
      // through re-scans that no longer saw it.
      field: 'lifecycle', headerName: 'Last scan', width: 128,
      type: 'singleSelect',
      valueOptions: [...LIFECYCLE],
      sortComparator: (a, b) =>
        (LIFECYCLE_RANK[a as string] ?? 9) - (LIFECYCLE_RANK[b as string] ?? 9),
      renderCell: (p) => {
        const c = LIFECYCLE_COLOR[p.value] ?? neon.muted
        return (
          // The sentence behind the word, on hover. `Resolved` is a
          // claim about a client's estate and a reader is entitled
          // to see what it rests on without opening the finding.
          <Chip size="small" label={LIFECYCLE_LABEL[p.value] ?? p.value}
            title={p.row.lifecycle_why ?? ''} sx={{
              height: 20, fontSize: 10, letterSpacing: '0.06em',
              bgcolor: alpha(c, 0.14), color: c,
              border: `1px solid ${alpha(c, 0.55)}`, cursor: 'help',
            }} />
        )
      },
    },
    {
      // Three states, because there are three answers. Available
      // means a script EXISTS; Confirmed means it ran here and
      // worked. The middle one is the one worth having: a proof
      // that needs a credential nobody has, or a person to click a
      // link, is real work that cannot be run from here -- neither
      // "no proof" nor "proven".
      //
      // The cell is an ACTION, not just a label: no proof yet means
      // "Prove" (write and queue one); a proof exists means "Reveal
      // Proof" (open the two-pane modal with template + output).
      field: 'poc_state', headerName: 'PoC', width: 168,
      type: 'singleSelect',
      valueOptions: [...POC_STATES],
      // Ranked in SQL too, for the same reason as severity.
      renderCell: (p) => {
        const c = POC_COLOR[p.value] ?? neon.muted
        const has = p.row.poc_id !== null && p.row.poc_id !== undefined
        const isProving = proving === p.row.id
        if (!has) {
          // No proof yet: offer to write and queue one.
          return (
            <Tooltip title={canWrite(project)
              ? 'Write a nuclei template for this finding and queue it for validation'
              : 'No proof has been written'}>
              <span onClick={(e) => {
                e.stopPropagation()
                if (canWrite(project)) {
                  setProving(p.row.id)
                  proveMut.mutate(p.row.id)
                }
              }}>
                <Button size="small" disabled={!canWrite(project) || isProving}
                  startIcon={isProving
                    ? <CircularProgress size={12} color="inherit" />
                    : <ScienceIcon sx={{ fontSize: 13 }} />}
                  sx={{ minWidth: 0, px: 0.6, py: 0, textTransform: 'none',
                        fontSize: 10.5, height: 22,
                        color: canWrite(project) ? neon.yellow : neon.muted }}>
                  {isProving ? 'Writing…' : 'Prove'}
                </Button>
              </span>
            </Tooltip>
          )
        }
        // A proof exists: open the two-pane modal.
        return (
          <Chip size="small" label="Reveal Proof"
            onClick={(e) => {
              e.stopPropagation()
              setPocTitle(p.row.title)
              setPocId(p.row.poc_id as number)
            }}
            icon={<VisibilityIcon sx={{ fontSize: 12 }} />}
            title={p.row.poc_detail ?? 'Open the proof'}
            sx={{
              height: 20, fontSize: 10, letterSpacing: '0.06em',
              bgcolor: alpha(c, 0.14), color: c,
              border: `1px solid ${alpha(c, 0.55)}`,
              cursor: 'pointer',
              '&:hover': { bgcolor: alpha(c, 0.26) },
            }} />
        )
      },
    },
    {
      field: 'status', headerName: 'Status', width: 104,
      type: 'singleSelect', valueOptions: ['open', 'closed'],
      renderCell: (p) => (
        <Box sx={{ color: p.value === 'open' ? neon.yellow : neon.muted }}>{p.value}</Box>
      ),
    },
    {
      // What a PERSON concluded. Next to Status on purpose: they are
      // adjacent questions and reading them together is the point.
      field: 'triage', headerName: 'Triage', width: 178,
      type: 'singleSelect', valueOptions: TRIAGE.map((t) => t.value),
      // The recorded reason (#533) rides on a tooltip: a cell has no
      // room for a paragraph, and the finding modal shows it in full.
      renderCell: (p) => {
        const r = p.row as { id: number; triage_note?: string | null; triage_by?: string | null }
        const shown = opt.value(triageKey(Number(r.id)),
                                String(p.value ?? 'needs_investigating'))
        return (
        <Tooltip title={r.triage_note
          ? `${r.triage_note}${r.triage_by ? ` (${r.triage_by})` : ''}` : ''}>
        <span>
        <Select size="small" variant="standard" disableUnderline
          value={shown}
          // Never disabled while a save is out: the next pick is a new
          // choice and the store makes the last one win.
          disabled={!canWrite(project)}
          onClick={(e) => e.stopPropagation()}
          onChange={(e) => void markTriage([Number(r.id)], e.target.value)}
          sx={{
            fontSize: 11.5,
            color: TRIAGE_COLOR[shown],
            '& .MuiSelect-select': { py: 0 },
          }}>
          {TRIAGE.map((t) => (
            <MenuItem key={t.value} value={t.value}
              sx={{ fontSize: 12, color: t.color }}>{t.label}</MenuItem>
          ))}
        </Select>
        </span>
        </Tooltip>
        )
      },
    },
    {
      // The formal verification: whether a bound proof/response and the
      // verbatim evidence quotes actually support this finding, with the
      // proof STRENGTH (the POE level) shown beside the word. A
      // different axis from Triage (what a person concluded) and PoC
      // (is there a runnable script). The value itself is set from the
      // finding modal, where the evidence quotes live -- a cell cannot
      // carry the enforcement, so this is a read-only chip here.
      field: 'verification_status', headerName: 'Verification', width: 168,
      type: 'singleSelect',
      valueOptions: VERIFICATION.map((v) => v.value),
      renderCell: (p) => {
        const c = VERIFICATION_COLOR[p.value] ?? neon.muted
        const strength = (p.row as Vuln).proof_strength
        return (
          <Tooltip title={`Proof strength: ${strength}`}>
            <Chip size="small"
              label={`${VERIFICATION_LABEL[p.value] ?? p.value}`
                + (strength && strength !== 'None' ? ` · ${strength}` : '')}
              onClick={(e) => { e.stopPropagation(); setDetail(p.row.id) }}
              sx={{
                height: 20, fontSize: 10, letterSpacing: '0.04em',
                bgcolor: alpha(c, 0.14), color: c,
                border: `1px solid ${alpha(c, 0.55)}`, cursor: 'pointer',
                '&:hover': { bgcolor: alpha(c, 0.26) },
              }} />
          </Tooltip>
        )
      },
    },
    {
      // A secret finding's live-validation state (issue #444): "show me
      // only confirmed-live secrets" is one filter. Blank for a finding
      // that carries no credential -- that is not "not validated".
      field: 'secret_validation', headerName: 'Secret', width: 128,
      // Filterable, not sortable: the server filters on it (FILTERABLE)
      // and there is no meaningful order of "live" against "no validator".
      sortable: false,
      type: 'singleSelect',
      valueOptions: SECRET_VALIDATION.map((v) => v.value),
      valueGetter: (v) => v ?? '',
      renderCell: (p) => {
        if (!p.value) return null
        const c = SECRET_VALIDATION_COLOR[p.value] ?? neon.muted
        return (
          <Chip size="small"
            label={SECRET_VALIDATION_LABEL[p.value] ?? p.value}
            onClick={(e) => { e.stopPropagation(); setDetail(p.row.id) }}
            sx={{
              height: 20, fontSize: 10, letterSpacing: '0.04em',
              bgcolor: alpha(c, 0.14), color: c,
              border: `1px solid ${alpha(c, 0.55)}`, cursor: 'pointer',
            }} />
        )
      },
    },
    { field: 'port', headerName: 'Port', width: 82, type: 'number',
      valueGetter: (v) => v ?? null,
      renderCell: (p) => p.value == null
        ? <Box component="span" sx={{ color: alpha(neon.muted, 0.35) }}>—</Box>
        : <Box sx={{ color: neon.cyan }}>{p.value}</Box> },
    { field: 'external_id', headerName: 'Source ID', width: 150,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => (
        <Box sx={{ color: alpha(neon.muted, 0.85), fontSize: 11.5 }}>{p.value}</Box>
      ) },
    { field: 'project_code', headerName: 'Project', width: 130,
      renderCell: (p) => (
        <Box sx={{ color: neon.purple, fontSize: 11.5, letterSpacing: '0.06em' }}>{p.value}</Box>
      ) },
  // `optVersion`: the cells read verdicts and severities through the
  // optimistic store, and without it the memo would go on rendering the
  // pre-click value. The setters are left out for the reason above.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  ], [canWrite, open, project, proving, proveMut, setPocId, optVersion])

  /* Two readings of the same findings. Secrets are not a severity
     or a filter on the grid above: the question there is "what is
     wrong with this estate", and the question here is "which of
     these several hundred candidate values is a real credential,
     and do any of them come from the same file" -- which needs the
     value and its origin side by side, and neither belongs in a
     column of the main table. */
  const strip = (
    <Tabs value={tab} onChange={(_, v) => setTab(v)}
      sx={{ minHeight: 34, px: 2, pt: 1,
            borderBottom: `1px solid ${alpha(neon.purple, 0.25)}` }}>
      <Tab value="all" label="All" sx={TAB_SX} />
      {/* The same findings asked two other ways, right after All
          because they are readings of it rather than a different
          dataset -- Secrets is the one that is a different question. */}
      <Tab value="by-target" label="By Target" sx={TAB_SX} />
      <Tab value="by-vuln" label="By Vuln" sx={TAB_SX} />
      {/* The same credentials asked two ways. By target answers
          "what is exposed on this host"; by type answers "what kinds
          of key does this estate leak", which is the one that finds
          the single AWS key sitting under four hundred base64
          strings. Named explicitly rather than leaving one as
          "Secrets": a bare label beside a qualified one reads as the
          general case, and neither of these is. */}
      <Tab value="secrets" label="Secrets by Target" sx={TAB_SX} />
      <Tab value="secrets-by-type" label="Secrets by Type" sx={TAB_SX} />
    </Tabs>
  )

  // Both panels are returned as siblings of the strip in a FRAGMENT,
  // not inside a wrapper, and that is load-bearing rather than tidy.
  // `DataTable`'s own root is `flex: 1; min-height: 0`, so it sizes
  // itself only when its parent is a flex column -- here, the one App
  // puts every view in. Wrapping it in a plain `<Box flex={1}>` gave
  // it an auto height instead, the grid grew to its full content, and
  // the Secrets table could not be scrolled at all.
  // Siblings of the strip in a fragment, for the reason spelled out
  // below: these panels size themselves against the view's flex
  // column and a wrapper would give them an auto height.
  if (tab === 'by-target' || tab === 'by-vuln') {
    return (
      <>
      {strip}
      {tab === 'by-target'
        ? <VulnsByTarget project={project} onFinding={setDetail}
            expand={expand} onExpand={setExpand} />
        : <VulnsByTitle project={project} onFinding={setDetail}
            expand={expand} onExpand={setExpand} />}
      <VulnModal id={detail} onClose={() => setDetail(null)}
        onHost={(proj, h) => { setDetail(null); open(proj, h) }} />
      </>
    )
  }

  if (tab === 'secrets' || tab === 'secrets-by-type') {
    return (
      <>
      {strip}
      <SecretsPanel project={project} onFinding={setDetail}
        groupBy={tab === 'secrets-by-type' ? 'type' : 'target'} />
      <VulnModal id={detail} onClose={() => setDetail(null)}
        onHost={(proj, h) => { setDetail(null); open(proj, h) }} />
      </>
    )
  }

  return (
    <>
      {strip}
      {/* Inside a plain Box with its own padding, NOT a flex child:
          the DataTable below has to stay the only thing that grows,
          or it sizes to its content and the table stops scrolling. */}
      <Box sx={{ px: 2, pt: 1 }}>
        <LifecycleStrip project={project} />
      </Box>
      <DataTable
        rows={data?.items ?? []}
        columns={columns as ColumnDef[]}
        loading={isLoading}
        error={error as Error | null}
        tableId="vulns"
        server={table}
        initialSort={{ field: 'severity', sort: 'asc' }}   // asc on rank = worst first
        hiddenColumns={project ? { project_code: false } : undefined}
        kind="vulns"
        project={project}
        canWrite={canWrite(project)}
        note={canWrite(project) ? undefined : 'read-only'}
        onSelectionChange={setSelected}
        extraActions={canWrite(project) ? (
          <Stack direction="row" spacing={1} sx={{
            alignItems: "center"
          }}>
            {selected.length > 0 && (
              <TextField select size="small" value=""
                onChange={(e) => void markTriage(selected, e.target.value)}
                sx={{ minWidth: 210 }}
                slotProps={{ inputLabel: { shrink: true } }}
                label={`Mark ${selected.length} selected`}>
                {TRIAGE.map((t) => (
                  <MenuItem key={t.value} value={t.value}
                    sx={{ fontSize: 12.5, color: t.color }}>{t.label}</MenuItem>
                ))}
              </TextField>
            )}
            {selected.length > 0 && (
              // Bulk verification. `verified` is enforced per finding by
              // the server -- a selection marked verified lands the ones
              // whose evidence supports it and reports the rest, so this
              // is safe to offer in bulk the way triage is.
              <TextField select size="small" value=""
                disabled={verifyBulk.isPending}
                onChange={(e) => {
                  setVerifyNote(null)
                  verifyBulk.mutate({ ids: selected, status: e.target.value })
                }}
                sx={{ minWidth: 200 }}
                slotProps={{ inputLabel: { shrink: true } }}
                label={`Verify ${selected.length} selected`}>
                {VERIFICATION.map((v) => (
                  <MenuItem key={v.value} value={v.value}
                    sx={{ fontSize: 12.5, color: v.color }}>{v.label}</MenuItem>
                ))}
              </TextField>
            )}
            {verifyNote && (
              <Box sx={{ fontSize: 11.5, color: neon.muted }}>{verifyNote}</Box>
            )}
            {refused > 0 && (
              <Box sx={{ fontSize: 11.5, color: neon.red }}>
                {refused} could not be changed — no write access on that
                engagement.
              </Box>
            )}
            {/* Beside the import button: both are "do something to
                this engagement's findings", and this is the one that
                sends traffic. */}
            <AutoPocButton project={project} />
            <ImportReportButton project={project} />
          </Stack>
        ) : undefined}
      />
      <VulnModal id={detail} onClose={() => setDetail(null)}
        onHost={(proj, h) => { setDetail(null); open(proj, h) }} />
      {/* Only on this tab: the PoC column lives in the findings
          table, and the rollup tabs show a collapsed row that no
          single proof belongs to. */}
      {pocId && project && (
        <PocModal project={project} pocId={pocId} title={pocTitle}
          onClose={() => { setPocId(null); setPocTitle(undefined) }} />
      )}
    </>
  );
}
