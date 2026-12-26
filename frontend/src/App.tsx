import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import {
  AppBar, Badge, Box, Button, Chip, CircularProgress, Divider, Drawer, IconButton,
  List, ListItemButton, ListItemIcon, ListItemText, MenuItem, Select, Skeleton, Stack,
  Toolbar, Tooltip, Typography, alpha, useMediaQuery, useTheme,
} from '@mui/material'
import TuneIcon from '@mui/icons-material/TuneOutlined'
import FolderIcon from '@mui/icons-material/FolderOutlined'
import DnsIcon from '@mui/icons-material/DnsOutlined'
import LanIcon from '@mui/icons-material/LanOutlined'
import RepositoryIcon from '@mui/icons-material/SourceOutlined'
import SoftwareIcon from '@mui/icons-material/Inventory2Outlined'
import BugReportIcon from '@mui/icons-material/BugReportOutlined'
import KeyIcon from '@mui/icons-material/VpnKeyOutlined'
import PublicIcon from '@mui/icons-material/PublicOutlined'
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined'
import BuildIcon from '@mui/icons-material/BuildOutlined'
import MemoryIcon from '@mui/icons-material/MemoryOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import SmartToyIcon from '@mui/icons-material/SmartToyOutlined'
import TasksIcon from '@mui/icons-material/Checklist'
import SessionsIcon from '@mui/icons-material/PlayCircleOutlined'
import RulesIcon from '@mui/icons-material/RuleOutlined'
import ApprovalsIcon from '@mui/icons-material/GavelOutlined'
import PersonIcon from '@mui/icons-material/PersonOutlined'
import SettingsIcon from '@mui/icons-material/SettingsOutlined'
import MonitorHeartIcon from '@mui/icons-material/MonitorHeartOutlined'
import DashboardIcon from '@mui/icons-material/DashboardOutlined'
import GroupIcon from '@mui/icons-material/GroupOutlined'
import LogoutIcon from '@mui/icons-material/Logout'
import MenuIcon from '@mui/icons-material/Menu'
import ChevronLeftIcon from '@mui/icons-material/ChevronLeft'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import TimelineIcon from '@mui/icons-material/Timeline'
import TrashIcon from '@mui/icons-material/DeleteOutlined'
import CoverageIcon from '@mui/icons-material/FactCheckOutlined'
import ChatIcon from '@mui/icons-material/ChatOutlined'
import LineageIcon from '@mui/icons-material/AccountTreeOutlined'
import TerminalIcon from '@mui/icons-material/Terminal'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from './lib/api'
import { useAuth } from './lib/auth'
import { useLive, type LiveState } from './lib/useLive'
import { useAnyUnseen } from './lib/c2unseen'
import { useStoredFlag } from './lib/useStoredFlag'
import { firstTargetPage } from './lib/targetTable'
import { isAlias, lastProject, onNavigate, parse, push, rememberProject, replace,
         settleNext, switchProject, switchView, type Route, type View } from './lib/route'
const C2View = lazy(() => import('./views/C2View').then((m) => ({ default: m.C2View })))
const TrashView = lazy(() => import('./views/TrashView').then((m) => ({ default: m.TrashView })))
const TimelineView = lazy(() => import('./views/TimelineView').then((m) => ({ default: m.TimelineView })))
import { GateView } from './views/GateView'
const ProjectsView = lazy(() => import('./views/ProjectsView').then((m) => ({ default: m.ProjectsView })))
const loadTargets = () => import('./views/TargetsView').then((m) => ({ default: m.TargetsView }))
const TargetsView = lazy(loadTargets)
const IntelView = lazy(() => import('./views/IntelView').then((m) => ({ default: m.IntelView })))
const preloadTargets = () => { void loadTargets().catch(() => {}) }
const ServicesView = lazy(() => import('./views/ServiceViews').then((m) => ({ default: m.ServicesView })))
const RepositoriesView = lazy(() => import('./views/RepositoriesView').then((m) => ({ default: m.RepositoriesView })))
const SoftwareView = lazy(() => import('./views/SoftwareView').then((m) => ({ default: m.SoftwareView })))
const VulnsView = lazy(() => import('./views/VulnsView').then((m) => ({ default: m.VulnsView })))
const OverviewView = lazy(() => import('./views/OverviewView').then((m) => ({ default: m.OverviewView })))
const ToolsView = lazy(() => import('./views/ToolsView').then((m) => ({ default: m.ToolsView })))
const SkillsView = lazy(() => import('./views/SkillsView').then((m) => ({ default: m.SkillsView })))
const CoverageView = lazy(() => import('./views/CoverageView').then((m) => ({ default: m.CoverageView })))
const TasksView = lazy(() => import('./views/TasksView').then((m) => ({ default: m.TasksView })))
const SessionsView = lazy(() => import('./views/SessionsView').then((m) => ({ default: m.SessionsView })))
const ApprovalRulesView = lazy(() => import('./views/ApprovalRulesView').then((m) => ({ default: m.ApprovalRulesView })))
const ApprovalsView = lazy(() => import('./views/ApprovalsView').then((m) => ({ default: m.ApprovalsView })))
const LineageView = lazy(() => import('./views/LineageView').then((m) => ({ default: m.LineageView })))
const CredentialsView = lazy(() => import('./views/CredentialsView').then((m) => ({ default: m.CredentialsView })))
const ProfileView = lazy(() => import('./views/ProfileView').then((m) => ({ default: m.ProfileView })))
const SiteConfigView = lazy(() => import('./views/SiteConfigView').then((m) => ({ default: m.SiteConfigView })))
const HealthView = lazy(() => import('./views/HealthView').then((m) => ({ default: m.HealthView })))
const WebView = lazy(() => import('./views/WebView').then((m) => ({ default: m.WebView })))
const ImportView = lazy(() => import('./views/ImportView').then((m) => ({ default: m.ImportView })))
const ReportsView = lazy(() => import('./views/ReportsView').then((m) => ({ default: m.ReportsView })))
const GhostsView = lazy(() => import('./views/GhostsView').then((m) => ({ default: m.GhostsView })))
const ProjectConfigView = lazy(() => import('./views/ProjectConfigView').then((m) => ({ default: m.ProjectConfigView })))
import { StandingOrdersButton } from './components/StandingOrders'
import { useHostModal } from './components/HostModal'
import { ViewBoundary } from './components/ViewBoundary'
import { SlackHandlePrompt } from './components/SlackHandlePrompt'
import { TrashNotice } from './components/TrashNotice'
const AgentView = lazy(() => import('./components/AgentPanel').then((m) => ({ default: m.AgentView })))
const UsersView = lazy(() => import('./views/UsersView').then((m) => ({ default: m.UsersView })))
import { neon, glow, blink } from './theme'
import { sorted } from './lib/sortOptions'

const ALL = '__all__'

/** A sidebar entry. `key` is a `View`, not a string, so a nav item
 *  pointing at a page that does not exist is a compile error rather
 *  than a click that silently lands on Targets. */
interface NavLeaf { key: View; label: string; icon: React.ReactNode
                    /** Unread activity under this item -- see `blink`. */
                    alert?: boolean
                    /** A count in a balloon; hidden at zero. */
                    badge?: number
                    /** Nested under the item above it. */
                    sub?: boolean }
interface NavNode extends NavLeaf { children?: NavLeaf[]
                    /** A line under this item. */
                    ruled?: boolean }
const RAIL = 186
const RAIL_COLLAPSED = 58

function LiveDot({ state }: { state: LiveState }) {
  const c = state === 'live' ? neon.green : state === 'connecting' ? neon.yellow : neon.red
  const label = state === 'live' ? 'Live — views refresh when data changes'
    : state === 'connecting' ? 'Reconnecting to the change stream…'
    : 'Offline — no change stream'
  return (
    <Tooltip title={label}>
      <Stack direction="row" spacing={0.9} sx={{
        alignItems: "center"
      }}>
        <Box sx={{ width: 9, height: 9, borderRadius: '50%', bgcolor: c,
                   boxShadow: `0 0 8px ${c}`,
                   animation: state === 'live' ? 'neonPulse 2.4s ease-out infinite' : 'none' }} />
        <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                          letterSpacing: '0.16em', color: c, textShadow: glow(c, 0.5) }}>
          {state === 'live' ? 'LIVE' : state === 'connecting' ? 'SYNC' : 'DOWN'}
        </Typography>
      </Stack>
    </Tooltip>
  );
}

function StatChip({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <Chip size="small" sx={{
      bgcolor: alpha(neon.bgDeep, 0.6), border: `1px solid ${alpha(color, 0.45)}`, fontSize: 11,
    }} label={
      <span>
        <span style={{ color: alpha(neon.muted, 0.85), letterSpacing: '0.08em' }}>{label} </span>
        <span style={{ color: color, fontWeight: 700, textShadow: glow(color, 0.5) }}>{value}</span>
      </span>
    } />
  )
}

export default function App() {
  const { me, loading, setupRequired, signOut } = useAuth()
  const qc = useQueryClient()
  // Initialised FROM the URL, so a theme switch — which remounts the
  // tree to recompute alpha() colors — lands back where you were
  // instead of resetting to Targets.
  // The search half too: `?tab=` and `?expand=` ride on the same bar
  // as the path, and dropping them here would mean a reload lands on
  // the default tab of the page it named.
  const [route, setRoute] = useState<Route>(() => parse(window.location.pathname, window.location.search))
  const view = route.view
  const project = route.project ?? (view === 'intel' ? ALL : lastProject() ?? ALL)
  const scope = project === ALL ? null : project
  const warmTargets = useCallback((code: string | null, tab?: string) => {
    if (code && tab !== 'collateral') void qc.prefetchQuery(firstTargetPage(code, tab))
  }, [qc])
  // Also cover an authenticated cold deep link. Once mounted, the view
  // owns subsequent filters and pagination rather than prefetching page zero.
  const [initialRoute] = useState(route)
  useEffect(() => {
    if (me && initialRoute.view === 'targets' && route === initialRoute) {
      warmTargets(scope, initialRoute.tab)
    }
  }, [me, initialRoute, route, scope, warmTargets])
  const setView = useCallback((v: View) => {
    if (v === 'targets' && view !== v) warmTargets(scope, route.tab)
    setRoute((r) => {
      const next = switchView(r, v, v === 'intel' ? scope : r.project)
      push(next)
      return next
    })
  }, [route.tab, scope, view, warmTargets])
  // Once visited, the chat stays mounted (hidden) so a draft or a question
  // still in flight survives looking at a table and coming back.
  const [chatSeen, setChatSeen] = useState(false)
  const agentOpen = view === 'agent'
  if (agentOpen && !chatSeen) setChatSeen(true)
  // Which nav groups are open. Undefined means "follow the selection", so
  // landing on Web from a link opens Services without being told to.
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({})
  // The project lives in the URL — except on a global view, whose URL
  // has no room for one. Remembering the last engagement keeps the
  // header selector meaningful there, and keeps it selected on the way
  // back out to Targets.
  const setProject = useCallback((code: string) => {
    rememberProject(code === ALL ? null : code)
    setRoute((r) => {
      const next = switchProject(r, code === ALL ? null : code)
      push(next)
      return next
    })
  }, [])

  // Keep the memory current as the URL changes, so a link someone
  // pasted sets the engagement for the rest of the session too.
  useEffect(() => {
    if (route.project) rememberProject(route.project)
  }, [route.project])

  // `/` resolves to the project list; say so in the address bar rather
  // than leaving a path that does not describe the page. replace, not
  // push, so Back does not bounce between / and /projects.
  //
  // The same for an alias form (`/ACME/vulns/1234`, `/projects/ACME/
  // vulns/1234`): `parse` reads it, and the bar is rewritten to the form
  // everything else writes (`/projects/ACME/vulns?finding=1234`), so a
  // link copied onward from here is the canonical one.
  useEffect(() => {
    if (window.location.pathname === '/' || isAlias(window.location.pathname)) {
      replace(route)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Back and Forward have to work, or the URL is decoration.
  useEffect(() => {
    // Back and Forward, AND anything that navigated in code.
    // `popstate` does not fire for `pushState`, so `onNavigate` is
    // how a modal opening reaches the route this component renders
    // from -- without it the bar said one thing and the app believed
    // another, and Back had nothing to undo.
    const onPop = () => setRoute(parse(window.location.pathname, window.location.search))
    window.addEventListener('popstate', onPop)
    const off = onNavigate(onPop)
    return () => { window.removeEventListener('popstate', onPop); off() }
  }, [])

  // The URL decides which modal is open, in BOTH directions.
  //
  // Opening one used to be invisible to the address bar: a pasted link
  // naming a host opened it, and clicking that same host in the grid
  // did not write the URL -- so the window could not be linked to,
  // reloaded, or closed with Back. This effect is now the only thing
  // that opens or closes it, and `open()` navigates rather than
  // setting state, which is what keeps the two from disagreeing.
  //
  // Keyed on a string of the whole address so it fires once per
  // navigation rather than on every render.
  const hostModal = useHostModal()
  const deepLink = route.host ? `${route.project}/${route.host}` : null
  useEffect(() => {
    if (route.host && route.project) hostModal.show(route.project, route.host)
    else hostModal.hide()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepLink])
  const [navOpen, setNavOpen] = useState(false)
  const [collapsed, toggleCollapsed] = useStoredFlag('oddjob.nav.collapsed', false)

  // The bloom is global, so it goes on <body> rather than a wrapper — the
  // backdrop grid and scanlines are body pseudo-elements and have to glow too.
  const authed = !!me
  useEffect(() => { if (authed) settleNext() }, [authed, route])
  const live = useLive(authed)
  const theme = useTheme()
  const wide = useMediaQuery(theme.breakpoints.up('lg'))
  const compact = useMediaQuery(theme.breakpoints.down('md'))

  const { data: projects } = useQuery({
    queryKey: ['projects'], queryFn: api.projects, enabled: authed,
  })
  // Above the early returns with every other hook -- see the note
  // by `webCheck`. Scoped like every other view: a session on an
  // engagement you are not looking at must not blink a tab that
  // then shows you nothing.
  const c2Unread = useAnyUnseen(scope)
  const { data: stats } = useQuery({
    queryKey: ['stats', scope], queryFn: () => api.stats(scope ?? undefined), enabled: authed,
  })

  // Preselect a sole project on initial load, but do not override a later
  // choice of All projects or switch away when the agent creates the first one.
  const initialProjectsLoaded = useRef(false)
  useEffect(() => {
    if (!projects || initialProjectsLoaded.current) return
    initialProjectsLoaded.current = true
    if (view !== 'intel' && project === ALL && !agentOpen && projects.items.length === 1) {
      setProject(projects.items[0].code)
    }
  }, [projects, project, agentOpen, setProject, view])

  // EVERY hook must be above the early returns below. Putting these two
  // after them meant React saw 15 hooks on the sign-in screen and 17
  // once authenticated, which is a hard error and rendered a blank page.
  // Everything waiting for a person, across projects: the sidebar balloon.
  const { data: waitingCount } = useQuery({
    queryKey: ['approvals', 'waiting-count'],
    queryFn: () => api.waitingApprovalCount(),
    // A hold lands while a model is mid-turn, so it is polled.
    refetchInterval: 10_000,
  })
  const waiting = waitingCount?.count ?? 0
  const webCheck = useQuery({
    queryKey: ['web-applicable', project],
    queryFn: () => api.webApplicable(project === ALL ? undefined : project),
    enabled: authed,
  })
  const webApplicable = webCheck.data?.applicable ?? false

  // Switching to a project with no web services while standing on Web
  // would leave an empty pane and a nav with nothing selected.
  useEffect(() => {
    if (view === 'web' && webCheck.data && !webApplicable) setView('services')
  }, [view, webApplicable, webCheck.data, setView])

  if (loading) {
    return <Box sx={{ flex: 1, display: 'grid', placeItems: 'center' }}>
      <CircularProgress aria-label="Checking session" sx={{ color: neon.cyan }} />
    </Box>
  }
  if (setupRequired || !authed) {
    return <Box className="scanlines" sx={{ height: '100%', display: 'flex' }}><GateView /></Box>
  }

  const siteAdmin = me.user.is_site_admin
  // Project admins get user management too — they administer membership of
  // their own projects. The server decides what they can actually do; this
  // only decides whether showing them the screen is useful.
  const projectAdmin = Object.values(me.projects).includes('admin')

  // Collapsed, the label is the only thing identifying an item and it
  // is not on screen — so it has to be on hover. The admin items and
  // the account row already did this; the main nav, which is most of
  // the sidebar, did not, leaving a column of unlabelled icons.
  //
  // Expanded, the text is right there and a tooltip repeating it is
  // noise, so this returns the item untouched.
  const withLabel = (key: string, label: string, depth: number,
                     item: React.ReactNode) => (
    isCollapsed
      ? <Tooltip key={`${depth}-${key}`} title={label} placement="right">
          {item as React.ReactElement}
        </Tooltip>
      : item
  )

  // One renderer for leaves and children alike, so a nested item is
  // visually a nav item with an indent rather than a different thing.
  const balloon = (count: number | undefined, icon: React.ReactNode) => (
    count
      ? <Badge badgeContent={count} max={999} color="error" data-badge="approvals"
          sx={{ '& .MuiBadge-badge': { fontSize: 9, height: 15, minWidth: 15, px: 0.4 } }}>
          {icon}
        </Badge>
      : icon
  )

  const navItem = (n: NavLeaf, on: boolean, depth: number) => withLabel(
    n.key, n.badge ? `${n.label} (${n.badge} waiting)` : n.label, depth,
    <ListItemButton key={`${depth}-${n.key}`} selected={on}
      onPointerEnter={n.key === 'targets' ? preloadTargets : undefined}
      onFocus={n.key === 'targets' ? preloadTargets : undefined}
      onClick={() => { setView(n.key); setNavOpen(false) }}
      sx={{
        mx: 1, mb: 0.3, borderRadius: 1,
        // A nested row has less width to spare: the indent is smaller, and
        // its icon and lettering tighter below, so no label overflows.
        pl: isCollapsed ? 1 : 2 + (depth + (n.sub ? 0.5 : 0)) * 1,
        justifyContent: isCollapsed ? 'center' : 'flex-start',
        pr: isCollapsed || depth ? 1 : 2,
        '&.Mui-selected': {
          background: alpha(neon.cyan, 0.12),
          borderLeft: `2px solid ${neon.cyan}`,
          '&:hover': { background: alpha(neon.cyan, 0.18) },
        },
        '&:hover': { background: alpha(neon.pink, 0.08) },
      }}>
      <ListItemIcon sx={{ minWidth: isCollapsed ? 0 : depth ? 28 : 34,
                          color: on ? neon.cyan : neon.muted,
                          ...(n.alert ? blink(neon.green) : {}) }}>
        {balloon(n.badge, n.icon)}
      </ListItemIcon>
      {!isCollapsed && (
        <ListItemText primary={n.label} slotProps={{ primary: {
          sx: { fontFamily: `'Orbitron', sans-serif`,
                fontSize: depth ? 10.5 : 11,
                letterSpacing: depth ? '0.04em' : '0.12em', textTransform: 'uppercase',
                color: on ? neon.cyan : neon.muted,
                ...(n.alert ? blink(neon.green) : {}) } } }} />
      )}
    </ListItemButton>)

  const groupSx = (anyOn: boolean) => ({
    mx: 1, mb: 0.3, borderRadius: 1, px: 2,
    '&.Mui-selected': { background: alpha(neon.cyan, 0.12) },
    '&:hover': { background: alpha(neon.pink, 0.08) },
    ...(anyOn ? { borderLeft: `2px solid ${alpha(neon.cyan, 0.4)}` } : {}),
  })

  const NAV: NavNode[] = [
    { key: 'projects', label: 'Projects', icon: <FolderIcon fontSize="small" />,
      ruled: true },
    { key: 'overview', label: 'Overview', icon: <DashboardIcon fontSize="small" /> },
    { key: 'targets', label: 'Targets', icon: <DnsIcon fontSize="small" /> },
    // Services is a group: each child is one view of what is listening.
    {
      key: 'services', label: 'Services', icon: <LanIcon fontSize="small" />,
      children: [
        { key: 'services', label: 'All', icon: <LanIcon fontSize="small" /> },
        // Web appears only once an http(s) port exists. An empty view
        // you have to click to discover is empty is worse than no entry.
        ...(webApplicable
          ? ([{ key: 'web', label: 'Web',
               icon: <PublicIcon fontSize="small" /> }] satisfies NavLeaf[])
          : []),
        { key: 'software', label: 'Software', icon: <SoftwareIcon fontSize="small" /> },
        { key: 'repositories', label: 'Repositories', icon: <RepositoryIcon fontSize="small" /> },
      ],
    },
    { key: 'vulns', label: 'Vulns', icon: <BugReportIcon fontSize="small" /> },
    { key: 'credentials', label: 'Credentials', icon: <KeyIcon fontSize="small" /> },
    {
      // The group's key is its first child's: where a click on it would go.
      key: 'aitasks', label: 'AI', icon: <SmartToyIcon fontSize="small" />,
      children: [
        { key: 'aitasks', label: 'Tasks', icon: <TasksIcon fontSize="small" /> },
        { key: 'sessions', label: 'Sessions', icon: <SessionsIcon fontSize="small" /> },
        { key: 'approvals', label: 'Waiting Approvals', sub: true, badge: waiting,
          icon: <ApprovalsIcon fontSize="small" /> },
        { key: 'approval-rules', label: 'Approval Rules', sub: true,
          icon: <RulesIcon fontSize="small" /> },
        { key: 'lineage', label: 'Lineage', icon: <LineageIcon fontSize="small" /> },
        { key: 'coverage', label: 'Coverage', icon: <CoverageIcon fontSize="small" /> },
        { key: 'agent', label: 'Chat', icon: <ChatIcon fontSize="small" /> },
        { key: 'skills', label: 'Skills', icon: <DescriptionIcon fontSize="small" /> },
        { key: 'tools', label: 'Tools', icon: <BuildIcon fontSize="small" /> },
      ],
    },
    // Debug is a tab on the Ghosts page; `ghost-debug` still opens it.
    { key: 'ghosts', label: 'Ghosts', icon: <MemoryIcon fontSize="small" /> },
    // Below Ghosts, because that is what catches the callbacks. Blinks while
    // a shell has said something nobody has read, and only from elsewhere.
    { key: 'c2', label: 'C2', icon: <TerminalIcon fontSize="small" />,
      alert: c2Unread && view !== 'c2' },
    { key: 'reports', label: 'Reports', icon: <DescriptionIcon fontSize="small" /> },
    // The whole engagement in order. Each row opens what it is about.
    { key: 'timeline', label: 'Timeline', icon: <TimelineIcon fontSize="small" /> },
    { key: 'trash', label: 'Trash', icon: <TrashIcon fontSize="small" /> },
    // No sidebar entry for Project Config: it is reached from the edit
    // button on its own row in Projects, which is where you already are
    // when you want it. The route still resolves, so existing links and
    // bookmarks keep working.
    //
    // No sidebar entry for import either: that happens from the table
    // you are already looking at (Targets, Services, Vulns), which
    // keeps the filters you had.
  ]
  const ADMIN_NAV: NavLeaf[] = [
    ...(siteAdmin ? ([{ key: 'health', label: 'Health',
        icon: <MonitorHeartIcon fontSize="small" /> }] satisfies NavLeaf[]) : []),
    ...(siteAdmin ? ([{ key: 'config', label: 'Site Config',
        icon: <SettingsIcon fontSize="small" /> }] satisfies NavLeaf[]) : []),
    ...(siteAdmin || projectAdmin ? ([{ key: 'users', label: 'Users',
        icon: <GroupIcon fontSize="small" /> }] satisfies NavLeaf[]) : []),
  ]

  // `Record<View, ...>`, not an inferred object: the keys are the route
  // table in lib/route.ts, so a view added here and not there -- or
  // there and not here -- fails to compile instead of shipping a page
  // that cannot be reloaded. `ghost-debug` was exactly that.
  const views: Record<View, React.ReactNode> = {
    projects: <ProjectsView onOpen={(c) => {
      // One history entry, not two: setProject then setView would make
      // Back land on the project's target list rather than the list of
      // projects you came from.
      const next: Route = { view: 'targets', project: c }
      warmTargets(c)
      push(next)
      setRoute(next)
    }}
      onConfigure={(c) => {
        const next: Route = { view: 'settings', project: c }
        push(next)
        setRoute(next)
      }} />,
    targets: <TargetsView project={scope} />,
    intel: <IntelView key={scope ?? 'all'} route={route} onNavigate={push} />,
    services: <ServicesView project={scope} />,
    software: <SoftwareView key={scope ?? 'all'} project={scope} />,
    repositories: <RepositoriesView key={scope ?? 'all'} project={scope} />,
    vulns: <VulnsView project={scope} />,
    coverage: <CoverageView project={scope} />,
    lineage: <LineageView project={scope} />,
    aitasks: <TasksView key={scope ?? 'all'} project={scope} />,
    sessions: <SessionsView key={scope ?? 'all'} project={scope} />,
    approvals: <ApprovalsView />,
    'approval-rules': <ApprovalRulesView key={scope ?? 'all'} project={scope} />,
    credentials: <CredentialsView project={scope} />,
    web: <WebView project={scope} />,
    import: <ImportView project={project === ALL ? null : project} />,
    reports: <ReportsView project={project === ALL ? null : project} />,
    ghosts: <GhostsView project={project === ALL ? null : project} />,
    // Kept so bookmarks and existing links resolve. It is the same
    // page with the Debug tab open, not a second view -- the
    // admin check lives there, because a route is not a control.
    'ghost-debug': <GhostsView project={project === ALL ? null : project}
                              tab="debug" />,
    // The agent's own window. Reached from the panel's pop-out rather
    // than from the nav: it is the same conversations the sidebar
    // shows, read on a screen of their own, and a nav entry for it
    // would read as a second agent.
    agent: null,           // rendered below, kept mounted
    c2: <C2View project={project === ALL ? null : project} />,
    trash: <TrashView key={scope ?? 'all'} project={project === ALL ? null : project} />,
    timeline: <TimelineView key={scope ?? 'all'} project={project === ALL ? null : project} />,
    settings: <ProjectConfigView project={project === ALL ? null : project} />,
    config: <SiteConfigView />,
    health: <HealthView />,
    overview: <OverviewView project={scope} />,
    skills: <SkillsView siteAdmin={siteAdmin} project={scope} />,
    tools: <ToolsView siteAdmin={siteAdmin} project={scope} />,
    users: <UsersView />,
    profile: <ProfileView />,
  }
  // Each view is its own chunk, fetched when it is first opened.
  //
  // Everything used to arrive in one 1,581 KB file before the sign-in
  // page could render — sixteen views, the terminal emulator, and
  // every dialog, for a user who was about to look at one of them.
  //
  // `GateView` is deliberately NOT lazy: it is the sign-in page, the
  // first thing anyone sees, and putting a chunk fetch in front of it
  // adds a round trip at the one moment nothing is cached.
  const body = (
    // The boundary is OUTSIDE Suspense and keyed on the view: a chunk
    // that fails leaves the error latched, and without the key the
    // next view the operator picks would show the previous one's
    // failure instead of trying.
    <ViewBoundary key={view}>
    <Suspense fallback={
      <Stack role="status" spacing={1} sx={{ p: 2 }}>
        <Typography color="text.secondary">Opening {view}…</Typography>
        <Skeleton animation={false} variant="rounded" height={36} />
        <Skeleton animation={false} variant="rounded" height={28} />
      </Stack>
    }>{views[view]}</Suspense>
    </ViewBoundary>
  )

  // The drawer is already an overlay on small screens, so collapsing there
  // would just make it a narrower overlay. Only the docked rail collapses.
  const isCollapsed = collapsed && !compact
  const railWidth = isCollapsed ? RAIL_COLLAPSED : RAIL

  const nav = (
    <Box sx={{ width: railWidth, height: '100%', display: 'flex', flexDirection: 'column',
               transition: 'width 160ms ease', overflowX: 'hidden',
               background: alpha(neon.bgDeep, 0.8), backdropFilter: 'blur(10px)',
               borderRight: `1px solid ${alpha(neon.pink, 0.3)}` }}>
      <Box sx={{ px: isCollapsed ? 0 : 2, py: 1.6, display: 'flex', alignItems: 'center',
                 justifyContent: isCollapsed ? 'center' : 'space-between', gap: 0.5 }}>
        <Typography variant="h6" sx={{ color: neon.pink, textShadow: glow(neon.pink, 1.4),
                                       fontSize: 17, userSelect: 'none', whiteSpace: 'nowrap' }}>
          {/* Split so the two halves take different accents. Collapsed,
              only the first survives — hence a three-letter first half. */}
          ODD{!isCollapsed && (
            <Box component="span" sx={{ color: neon.cyan, textShadow: glow(neon.cyan, 1.4) }}>JOB</Box>
          )}
        </Typography>
        {!compact && !isCollapsed && (
          <Tooltip title="Collapse sidebar">
            <IconButton size="small" onClick={toggleCollapsed}
              sx={{ color: neon.muted, '&:hover': { color: neon.cyan } }}>
              <ChevronLeftIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        )}
      </Box>
      {!compact && isCollapsed && (
        <Tooltip title="Expand sidebar" placement="right">
          <IconButton size="small" onClick={toggleCollapsed}
            sx={{ mx: 'auto', mb: 0.5, color: neon.muted, '&:hover': { color: neon.cyan } }}>
            <ChevronRightIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      )}
      <Divider sx={{ borderColor: alpha(neon.pink, 0.22) }} />
      <List dense sx={{ flex: '1 1 auto', minHeight: 0, overflowY: 'auto', pt: 1 }}>
        {NAV.flatMap((n) => {
          const kids = n.children
          if (!kids) {
            const item = navItem(n, view === n.key, 0)
            return n.ruled ? [item, <Divider key="rule" sx={{
              my: 1, mx: isCollapsed ? 1 : 2, borderColor: alpha(neon.purple, 0.35) }} />]
              : [item]
          }
          // The rail has no room to expand, so every page gets its own icon.
          if (isCollapsed) {
            return kids.map((k) => navItem(
              k.label === 'All' ? { ...k, label: n.label } : k, view === k.key, 0))
          }
          const anyOn = kids.some((k) => view === k.key)
          const expanded = openGroups[n.key] ?? anyOn
          return [
            <ListItemButton key={`group-${n.key}`} aria-expanded={expanded}
              onClick={() => setOpenGroups((g) => ({ ...g, [n.key]: !expanded }))}
              sx={groupSx(anyOn)}>
              <ListItemIcon sx={{ minWidth: 34, color: anyOn ? neon.cyan : neon.muted }}>
                {/* On the group only while it hides the item that has it. */}
                {balloon(expanded ? 0 : kids.reduce((n, k) => n + (k.badge ?? 0), 0), n.icon)}
              </ListItemIcon>
              <ListItemText primary={n.label} slotProps={{ primary: {
                sx: { fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
                      letterSpacing: '0.12em', textTransform: 'uppercase',
                      color: anyOn ? neon.cyan : neon.muted } } }} />
              <ExpandMoreIcon sx={{
                fontSize: 16, color: neon.muted,
                transition: 'transform .15s',
                transform: expanded ? 'rotate(180deg)' : 'none' }} />
            </ListItemButton>,
            ...(expanded
              ? kids.map((k) => navItem(k, view === k.key, 1))
              : []),
          ]
        })}
        {ADMIN_NAV.length > 0 && (
          <Divider sx={{ my: 1, mx: isCollapsed ? 1 : 2,
                         borderColor: alpha(neon.purple, 0.35) }} />
        )}
        {ADMIN_NAV.map((n) => {
          const on = view === n.key
          const item = (
            <ListItemButton key={n.key} selected={on}
              onClick={() => { setView(n.key); setNavOpen(false) }}
              sx={{
                mx: 1, mb: 0.3, borderRadius: 1,
                justifyContent: isCollapsed ? 'center' : 'flex-start',
                px: isCollapsed ? 1 : 2,
                '&.Mui-selected': {
                  background: alpha(neon.purple, 0.16),
                  borderLeft: `2px solid ${neon.purple}`,
                  '&:hover': { background: alpha(neon.purple, 0.22) },
                },
                '&:hover': { background: alpha(neon.purple, 0.1) },
              }}>
              <ListItemIcon sx={{ minWidth: isCollapsed ? 0 : 34,
                                  color: on ? neon.purple : neon.muted }}>
                {n.icon}
              </ListItemIcon>
              {!isCollapsed && (
                <ListItemText primary={n.label} slotProps={{ primary: {
                  sx: { fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
                        letterSpacing: '0.12em', textTransform: 'uppercase',
                        color: on ? neon.purple : neon.muted,
                        textShadow: on ? glow(neon.purple, 0.5) : undefined },
                } }} />
              )}
            </ListItemButton>
          )
          return isCollapsed
            ? <Tooltip key={n.key} title={n.label} placement="right">{item}</Tooltip>
            : item
        })}
      </List>
      <Divider sx={{ borderColor: alpha(neon.pink, 0.22) }} />
      <Tooltip title={isCollapsed ? me.user.username : ''} placement="right">
        <ListItemButton selected={view === 'profile'}
          onClick={() => { setView('profile'); setNavOpen(false) }}
          sx={{
            // flex:0 0 auto and an explicit height: as the last child of a
            // column flex container this button was absorbing all the
            // leftover space and rendering 408px tall.
            flex: '0 0 auto', minHeight: 34, maxHeight: 34, py: 0,
            m: 1, borderRadius: 1,
            justifyContent: isCollapsed ? 'center' : 'flex-start',
            px: isCollapsed ? 1 : 2,
            '&.Mui-selected': { background: alpha(neon.cyan, 0.12) } }}>
          <ListItemIcon sx={{ minWidth: isCollapsed ? 0 : 34,
                              color: view === 'profile' ? neon.cyan : neon.muted }}>
            <PersonIcon fontSize="small" />
          </ListItemIcon>
          {!isCollapsed && (
            <ListItemText primary={me.user.username} slotProps={{ primary: {
              sx: { fontSize: 12, color: view === 'profile' ? neon.cyan : neon.text,
                    overflow: 'hidden', textOverflow: 'ellipsis' } } }} />
          )}
        </ListItemButton>
      </Tooltip>
    </Box>
  )

  return (
    <Box className="scanlines" sx={{ height: '100%', display: 'flex' }}>
      {compact
        ? <Drawer open={navOpen} onClose={() => setNavOpen(false)}
            slotProps={{ paper: { sx: { backgroundImage: 'none', border: 0 } } }}>{nav}</Drawer>
        : <Box sx={{ flexShrink: 0 }}>{nav}</Box>}

      <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        {/* The header is about the PROJECT — which one, and how big it is.
            Navigation lives in the rail, so the two do not compete. */}
        <AppBar position="static" elevation={0}>
          <Toolbar variant="dense" sx={{ gap: 1.5, flexWrap: 'wrap', py: 0.5 }}>
            {compact && (
              <IconButton size="small" onClick={() => setNavOpen(true)} sx={{ color: neon.pink }}>
                <MenuIcon fontSize="small" />
              </IconButton>
            )}
            <Select size="small" value={project} onChange={(e) => setProject(e.target.value)}
              sx={{
                minWidth: 210, height: 32, fontSize: 12.5,
                fontFamily: `'Share Tech Mono', monospace`, color: neon.cyan,
                '.MuiOutlinedInput-notchedOutline': { borderColor: alpha(neon.cyan, 0.45) },
                '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: neon.cyan },
                '.MuiSelect-icon': { color: neon.cyan },
              }}>
              <MenuItem value={ALL} sx={{ fontSize: 12.5 }}>All projects</MenuItem>
              <Divider />
              {sorted(projects?.items ?? [], (p) => p.code).map((p) => (
                <MenuItem key={p.code} value={p.code} sx={{ fontSize: 12.5 }}>
                  {p.code}
                  <Box component="span" sx={{ ml: 1, color: neon.muted, fontSize: 11 }}>
                    {p.total_targets}
                  </Box>
                </MenuItem>
              ))}
            </Select>

            {/* The project's name was static text here. It is now the
                way into that project's configuration — the same place
                the tune button on the Projects row goes, with the same
                icon and the same tooltip, so the two read as one thing
                rather than two.

                Absent entirely under "All projects", rather than
                present and disabled: there is no project to configure,
                so a greyed button would be offering something that
                does not exist. The agent button beside it is disabled
                instead because the agent is a real thing you could
                talk to once you pick an engagement. */}
            {scope && (
              <Tooltip title={`Configure ${
                projects?.items.find((p) => p.code === scope)?.codename || scope}`}>
                <Button size="small" startIcon={<TuneIcon fontSize="small" />}
                  onClick={() => setView('settings')}
                  sx={{
                    textTransform: 'none', fontSize: 12.5, minWidth: 0,
                    py: 0.25, px: 1,
                    color: view === 'settings' ? neon.cyan : neon.muted,
                    '&:hover': { color: neon.cyan,
                                 background: alpha(neon.cyan, 0.08) },
                  }}>
                  {/* The dropdown shows the CODE; this is the name,
                      which is different information and worth keeping.
                      It folds away on a narrow screen and the icon
                      alone carries the button. */}
                  <Box component="span"
                    sx={{ display: { xs: 'none', sm: 'inline' } }}>
                    {projects?.items.find((p) => p.code === scope)?.name}
                  </Box>
                </Button>
              </Tooltip>
            )}

            {/* Beside the project's own configuration, because that is
                what these are: settings on the engagement, not a
                property of the Targets table they used to sit above.
                They moved here from a strip of seven controls wedged
                over that table, where they ate the height the table
                needed and explained themselves only on hover.

                The running count stays on the button. These policies
                scan a client's estate unattended, so "three running"
                has to be readable without opening anything. */}
            {scope && <StandingOrdersButton project={scope} />}

            <Box sx={{ flex: 1 }} />

            {wide && stats && (
              <Stack direction="row" spacing={1} sx={{
                alignItems: "center"
              }}>
                <StatChip label="TARGETS" value={stats.targets} color={neon.pink} />
                <StatChip label="PWNED" value={stats.hacked} color={neon.red} />
                <StatChip label="OPEN" value={stats.open_ports} color={neon.cyan} />
                <StatChip label="VULNS" value={stats.vulns} color={neon.yellow} />
                <StatChip label="CRIT" value={stats.by_severity?.critical ?? 0} color={neon.red} />
              </Stack>
            )}
            <Tooltip title="Chat with the agent">
              <span>
                <IconButton size="small" aria-label="Chat with the agent"
                  onClick={() => setView('agent')}
                  sx={{
                    color: agentOpen ? neon.cyan : alpha(neon.muted, 0.8),
                    filter: agentOpen ? `drop-shadow(0 0 6px ${neon.cyan})` : undefined,
                    '&:hover': { color: neon.cyan },
                  }}>
                  <SmartToyIcon fontSize="small" />
                </IconButton>
              </span>
            </Tooltip>
            <LiveDot state={live} />
            <Tooltip title="Sign out">
              <IconButton size="small" onClick={signOut}
                sx={{ color: neon.muted, '&:hover': { color: neon.pink } }}>
                <LogoutIcon fontSize="small" />
              </IconButton>
            </Tooltip>
          </Toolbar>
        </AppBar>

        {/* The page frame. Every view renders into this one bounded,
            fixed-height column: it takes exactly the space left under
            the header (flex: 1), is allowed to shrink below its content
            (minHeight: 0) and clips rather than growing (overflow:
            hidden). So the window itself never scrolls and the layout
            re-fits on resize; a view that is too tall must scroll
            something INSIDE here — in practice its DataTable, which is
            already built as a flex child (flex: 1; minHeight: 0; its
            grid does the scrolling). A view that instead returns a tall
            block will clip at this frame, which is the visible signal
            that it needs its own internal scroll region rather than a
            second page scrollbar. The view's own elements are the flex
            items of this column, exactly as they were of the column
            above before this frame existed, so a correct table view is
            unchanged; what is new is that an incorrect one can no longer
            push the whole page. */}
        <Box sx={{ flex: 1, minHeight: 0, display: 'flex',
                   flexDirection: 'column', overflow: 'hidden' }}>
          {!agentOpen && body}
          {chatSeen && (
            <Box sx={{ flex: 1, minHeight: 0, flexDirection: 'column',
                       display: agentOpen ? 'flex' : 'none' }}>
              <ViewBoundary>
                <Suspense fallback={<CircularProgress aria-label="Opening chat" size={22}
                  sx={{ m: 'auto' }} />}>
                  <AgentView project={scope} shown={agentOpen} />
                </Suspense>
              </ViewBoundary>
            </Box>
          )}
        </Box>
      </Box>

      <SlackHandlePrompt project={scope} />
      <TrashNotice />
    </Box>
  );
}
