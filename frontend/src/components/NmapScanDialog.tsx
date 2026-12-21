/**
 * Queue an nmap run on a Ghost agent, in words rather than flags.
 *
 * The flags are shown as secondary text because the operator has to be
 * able to check them, but the choices are named for what they do. The
 * dialog's real job is the gap between what is asked for and what will
 * run: the agent builds the command line from its own capabilities, so
 * "SYN scan" on an unprivileged agent is a connect scan and the only
 * honest thing to do is say so before it is queued. See `nmapPlan`.
 */
import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Checkbox, DialogActions, DialogContent,
  FormControlLabel, Radio, RadioGroup, Stack, TextField, Tooltip,
  Typography, alpha,
} from '@mui/material'
import { useQueryClient } from '@tanstack/react-query'
import { neon } from '../theme'
import {
  AgentChooser, Argv, Caveat, EnumerateDialog, FleetNotice,
} from './EnumerateBits'
import {
  NMAP_DEFAULTS, NMAP_SCRIPTS, UDP_TOP_PORTS, detach, nmapPlan, queue,
  queueEach, rawSockets, needsRegion, useFleet, type AgentChoice,
  type NmapOptions, type NmapScripts, type Report,
} from './ghostTasking'

/** Label plus its flag, so both readings are available at a glance. */
function Flag({ text, flag }: { text: string; flag: string }) {
  return (
    <Stack direction="row" spacing={1} sx={{
      alignItems: "baseline"
    }}>
      <Box sx={{ fontSize: 13 }}>{text}</Box>
      <Box sx={{ fontFamily: `'Share Tech Mono', monospace`, fontSize: 11,
                 color: alpha(neon.cyan, 0.85) }}>{flag}</Box>
    </Stack>
  );
}

export function NmapScanDialog({ project, targets, onClose, onQueued }: {
  project: string
  /** Hosts or ranges, exactly as nmap will be given them. */
  targets: string[]
  onClose: () => void
  /** Reports on the work once it finishes. Called after this has
   *  already closed — see `detach`. */
  onQueued?: Report
}) {
  const qc = useQueryClient()
  const fleet = useFleet(project)
  const [agent, setAgent] = useState<AgentChoice>(null)
  const [region, setRegion] = useState('')
  const [o, setO] = useState<NmapOptions>(NMAP_DEFAULTS)

  const priv = rawSockets(fleet, agent)
  const plan = useMemo(
    () => nmapPlan(o, targets, priv, agent === null),
    [o, targets, priv, agent])

  const set = <K extends keyof NmapOptions>(k: K, v: NmapOptions[K]) =>
    setO((p) => ({ ...p, [k]: v }))

  const regionMissing = needsRegion(fleet, agent) && !region.trim()
  const stop = plan.blockers.length > 0 || !!fleet.blocked || regionMissing

  const run = () => {
    detach(async () => {
      // The install goes first and as a separate task: the server only
      // accepts `install` addressed to one agent, and nmap's package is
      // what carries the NSE library. Queued before the scan so the
      // agent takes them in order.
      if (o.installTools && agent !== null) {
        await queue(project, agent, 'install', { tools: ['nmap'] }, region)
      }
      // One task per target. Scanning twelve hosts as a single task
      // puts all twelve on one agent and loses the lot if any part of
      // it fails; split, they spread across the fleet and each reports
      // on its own. `targets` is replaced per task; everything else the
      // plan decided — ports, flags, NSE — is carried through
      // unchanged, so what runs is still what the preview showed.
      const { targets: _planned, ...flags } = plan.args
      const { ids, failed } = await queueEach(project, agent, 'nmap', targets,
                                              flags, region)
      if (!ids.length) {
        throw new Error(`Nothing was queued. ${failed[0]?.why ?? ''}`)
      }
      await qc.invalidateQueries({ queryKey: ['agents'] })
      return (`Queued ${ids.length} task${ids.length === 1 ? '' : 's'}, one `
        + `per target. ${ids.length === 1 ? 'It is' : 'They are'} waiting `
        + `for an agent, not running yet — the Ghost page shows when `
        + `${ids.length === 1 ? 'it starts' : 'they start'}.`
        + (failed.length
           ? ` ${failed.length} refused: ${failed[0].subject} — `
             + `${failed[0].why}`
           : ''))
    }, onQueued, onClose,
       `Queueing ${targets.length} nmap scan${targets.length === 1 ? '' : 's'}…`)
  }

  return (
    <EnumerateDialog accent={neon.cyan} onClose={onClose}
      title={`ENUMERATE WITH NMAP → ${targets.length === 1 ? targets[0]
        : `${targets.length} targets`}`}>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <FleetNotice fleet={fleet} />

          <AgentChooser fleet={fleet} value={agent} onChange={setAgent}
            region={region} onRegion={setRegion} />

          <Box>
            <Typography sx={{ fontSize: 11, letterSpacing: '0.12em',
                              textTransform: 'uppercase', color: neon.cyan,
                              fontFamily: `'Orbitron', sans-serif`, mb: 0.5 }}>
              Scan type
            </Typography>
            <RadioGroup value={o.scan}
              onChange={(e) => set('scan', e.target.value as 'syn' | 'connect' | 'udp')}>
              <FormControlLabel value="syn" control={<Radio size="small" />}
                label={<Flag text="SYN scan" flag="-sS" />} />
              <FormControlLabel value="connect" control={<Radio size="small" />}
                label={<Flag text="TCP connect scan" flag="-sT" />} />
              <FormControlLabel value="udp" control={<Radio size="small" />}
                label={<Flag text={`UDP scan, ${UDP_TOP_PORTS} commonest ports`}
                              flag={`-sU --top-ports ${UDP_TOP_PORTS}`} />} />
            </RadioGroup>
            <Caveat>
              A SYN scan needs raw sockets and the agent may not have them —
              the Ghost list reports that as <i>privileged</i>. The agent picks
              between <b>-sS</b> and <b>-sT</b> itself from what it can do;
              Oddjob cannot override it either way.
            </Caveat>
            {o.scan === 'udp' && (
              <Caveat>
                UDP is the one it cannot pick for you, so this is sent
                explicitly. It is also the only scan here that <b>fails</b>
                without raw sockets rather than quietly running something
                weaker — and the only one where finding nothing means
                nothing answered, not that nothing is listening.
              </Caveat>
            )}
          </Box>

          <Stack>
            <Tooltip title={o.aggressive
              ? 'Aggressive already runs version detection'
              : 'Ask each open port what it is running'}>
              <FormControlLabel
                control={<Checkbox size="small" disabled={o.aggressive}
                  checked={o.versionDetect || o.aggressive}
                  onChange={(e) => set('versionDetect', e.target.checked)} />}
                label={<Flag text="Service and version detection" flag="-sV" />} />
            </Tooltip>
            <FormControlLabel
              control={<Checkbox size="small" checked={o.skipHostDiscovery}
                onChange={(e) => set('skipHostDiscovery', e.target.checked)} />}
              label={<Flag text="Skip host discovery, treat every target as online"
                            flag="-Pn" />} />
            <Tooltip title={o.ports.trim()
              ? 'nmap refuses -F alongside a port list — clear Ports to use it'
              : o.scan === 'udp'
                ? 'A TCP top-100 sweep; it cannot combine with a UDP scan'
                : 'Limit the sweep to nmap’s 100 commonest ports'}>
              <FormControlLabel
                control={<Checkbox size="small" checked={o.fast}
                  disabled={!!o.ports.trim() || o.scan === 'udp'}
                  onChange={(e) => set('fast', e.target.checked)} />}
                label={<Flag text="Fast scan: nmap's 100 commonest ports"
                              flag="-F" />} />
            </Tooltip>
            <FormControlLabel
              control={<Checkbox size="small" checked={o.aggressive}
                onChange={(e) => set('aggressive', e.target.checked)} />}
              label={<Flag text="Aggressive: OS, version, default scripts, traceroute"
                            flag="-A" />} />
            <Tooltip title={o.aggressive
              ? 'Aggressive already includes OS detection'
              : 'Fingerprint the operating system'}>
              <FormControlLabel
                control={<Checkbox size="small" disabled={o.aggressive}
                  checked={o.osDetect || o.aggressive}
                  onChange={(e) => set('osDetect', e.target.checked)} />}
                label={<Flag text="OS detection" flag="-O" />} />
            </Tooltip>
            {o.aggressive && (
              <Caveat>
                <b>-A</b> implies <b>-sV</b> and <b>-O</b>, so those two are
                locked on and are not sent again. Passing them alongside it
                would be a longer command line saying the same thing.
              </Caveat>
            )}
          </Stack>

          <Box>
            <Typography sx={{ fontSize: 11, letterSpacing: '0.12em',
                              textTransform: 'uppercase', color: neon.cyan,
                              fontFamily: `'Orbitron', sans-serif`, mb: 0.5 }}>
              NSE scripts with version detection
            </Typography>
            <RadioGroup value={o.scripts}
              onChange={(e) => set('scripts', e.target.value as NmapScripts)}>
              {NMAP_SCRIPTS.map((m) => (
                <Tooltip key={m.value} title={m.help} placement="right">
                  <FormControlLabel value={m.value}
                    control={<Radio size="small" />}
                    label={<Flag text={m.label} flag={m.flag} />} />
                </Tooltip>
              ))}
            </RadioGroup>
            <Caveat>
              The curated set includes <b>vuln</b> scripts and MySQL/MSSQL
              <b> empty-password login attempts</b>. On an engagement limited
              to versions or banners, choose <b>Banner only</b> or <b>No
              scripts</b>. Those refuse aggressive (<b>-A</b> runs nmap’s
              default scripts). A Ghost older than this option ignores it and
              runs the curated set.
            </Caveat>
          </Box>

          <TextField
            size="small" label="Ports" value={o.ports} placeholder="22,80,443 or 1-1024"
            onChange={(e) => set('ports', e.target.value)}
            helperText="Left empty, the agent decides. Naming ports also stops it
                        adding -F, which nmap refuses alongside -p." />

          <Tooltip title={agent === null
            ? 'Installing is addressed to one agent — the server refuses it for the pool'
            : ''}>
            <FormControlLabel
              control={<Checkbox size="small" checked={o.installTools}
                disabled={agent === null}
                onChange={(e) => set('installTools', e.target.checked)} />}
              label={<Box sx={{ fontSize: 13 }}>
                Install any NSE script it needs automatically
              </Box>} />
          </Tooltip>
          <Caveat>
            What this can actually do is install <b>nmap</b> on the agent, which
            brings its script library with it. Ghost has no way to fetch an
            individual NSE script, so a script that is not in that library will
            still be missing and nmap will say so.
          </Caveat>

          {plan.warnings.map((w) => (
            <Alert key={w} severity="warning" variant="outlined" sx={{ fontSize: 11.5 }}>
              {w}
            </Alert>
          ))}
          {plan.blockers.map((b) => (
            <Alert key={b} severity="error" variant="outlined" sx={{ fontSize: 11.5 }}>
              {b}
            </Alert>
          ))}

          <Box>
            <Typography sx={{ fontSize: 10.5, color: neon.muted, mb: 0.5 }}>
              What the agent will run
            </Typography>
            <Argv text={plan.argv} repeat={targets.length} />
          </Box>
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Close</Button>
        <Button variant="outlined" disabled={stop} onClick={run}
          sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.6) }}>
          Queue scan
        </Button>
      </DialogActions>
    </EnumerateDialog>
  )
}
