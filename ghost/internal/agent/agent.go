// Package agent is the loop: register, heartbeat, run, report.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/blockwatch"
	"github.com/xsecurity-ai/oddjob/ghost/internal/browserfetch"
	"github.com/xsecurity-ai/oddjob/ghost/internal/capacity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/client"
	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"github.com/xsecurity-ai/oddjob/ghost/internal/debuglog"
	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
	"github.com/xsecurity-ai/oddjob/ghost/internal/retire"
	"github.com/xsecurity-ai/oddjob/ghost/internal/shell"
	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
	"github.com/xsecurity-ai/oddjob/ghost/internal/spool"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tasks"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tools"
	"github.com/xsecurity-ai/oddjob/ghost/internal/welcome"
)

type Agent struct {
	cfg *config.Config
	// capFromServer: cap_ came from Oddjob rather than from measuring
	// the host. A bool rather than sniffing capWhy for a phrase --
	// that string is for an operator to read, and making control flow
	// depend on its wording means rewording it silently changes
	// behaviour.
	capFromServer bool
	// capServerWant is the number Oddjob last asked for, 0 for no
	// opinion. Kept separately from cap_ so that a host which had to
	// be held below it can go back up on its own once the memory
	// frees, without waiting for the server to repeat itself.
	capServerWant int
	// capMeasured is the last answer from measuring this host, and
	// why. Kept even while Oddjob's number is in force, because it is
	// the input to the clamp -- see clampCapacity.
	capMeasured    int
	capMeasuredWhy string
	cli            *client.Client
	sp             *spool.Spool
	id             *identity.Identity
	// shells holds the ports Oddjob has asked this Ghost to keep
	// open for callbacks, and the one tunnel home they share. Nil
	// until the first beat that asks for one: a Ghost nobody has
	// given a listener should hold no socket and dial nothing.
	shells *shell.Manager
	// proxy is the SOCKS tunnel, nil until the first beat on which
	// both switches are on -- see proxy.go. proxyDeclined records that
	// Oddjob asked and this agent's own switch said no, so that is
	// logged once rather than on every beat.
	proxy         *proxyTunnel
	proxyDeclined bool
	// When this process came up. The dead-man switch falls back to it
	// when there has never been a successful contact to measure from,
	// so a Ghost that enrolled and immediately lost the server still
	// cleans itself up instead of sitting on the host forever.
	started time.Time

	mu      sync.Mutex
	busy    bool
	current int
	// running is every task in flight, not just one, and its kind.
	// `busy` and `current` are kept alongside it so the status endpoint
	// and any server predating concurrency still read something true.
	// The kind is what lets the affordability check charge an
	// in-process crawl to the agent's own heap -- see capacity.Load.
	running map[int]string
	// cancels holds each running task's own CancelCauseFunc, keyed like
	// `running` and kept in step with it: set where a task is added,
	// deleted where it is removed. Cancelling one with tasks.ErrCancelled
	// is how Oddjob's `cancel` reaches a scan -- see applyCancels.
	cancels map[int]context.CancelCauseFunc
	// acks are cancel ids this agent has acted on and not yet told the
	// server about. Sent on the next beat; cleared only once that beat
	// has been answered, so a failed beat resends them.
	acks map[int]struct{}
	// cap_ is what this host was assessed able to run at once, and the
	// reasoning. Re-derived as load changes, which is what makes the
	// tuning live rather than a decision taken once at install.
	cap_   int
	capWhy string
	//: Why the host is refusing new work, "" when it is not. Held so
	//: the log records the transition rather than every heartbeat.
	pressure string
	// What the LAST check concluded, which capacity.Check needs to
	// know which threshold applies -- see capacity.resumeFraction.
	// Separate from `pressure`, which is the message: that is empty
	// both before the first check and when nothing is wrong, and
	// those are not the same state.
	pressureOn bool
	// agentMemOn is the same for the agent's OWN memory against its
	// soft limit (capacity.AgentPressure), kept apart so a host that
	// recovers does not clear a heap that has not.
	agentMemOn bool
	// agentBaseMB is the agent's own memory the last time it was
	// running nothing: the idle figure in-process growth is measured
	// from. 0 until it has been seen idle.
	agentBaseMB int
	// bootID names this process to the server, and lastExit is how
	// the previous one ended, "" if cleanly -- see runstate.go.
	bootID   string
	lastExit string
	// missing is {tool: why} for everything this host could not get.
	// The server reads it to avoid sending work that needs them.
	missing map[string]string
	wake    chan struct{}

	// bw tells a block (a WAF, a rate limit on a host that WAS
	// answering) apart from a host that was never reachable. Fed from
	// the HTTP path, drained onto every heartbeat.
	bw *blockwatch.Watch
	// outboundIP is the address Oddjob last told this Ghost it has.
	// A heartbeat that reports a different one is an IP cycle, and the
	// block tracker re-baselines against it. Guarded by mu.
	outboundIP string

	// ipv6 is the last recon.CheckIPv6 answer, nil before the first.
	ipv6 atomic.Pointer[recon.IPv6]

	// dbg holds this agent's own recent log so the server can be
	// told what it has been doing. Enabled from Oddjob, per agent,
	// and off until it is -- see internal/debuglog.
	dbg *debuglog.Buffer
	//: What the process logger's output should be. Kept so it can be
	//: compared against the live one and put back -- see
	//: `reclaimLogger`, and the library that makes that necessary.
	logw io.Writer

	// welcome serves the static "Welcome to Oddjob" decoy page, so a
	// subdomain takeover of this Ghost's address can be proved. Its
	// enable/port config comes from every register's response and is
	// applied there; idempotent, so an unchanged config rebinds nothing.
	welcome *welcome.Server
}

func New(cfg *config.Config) *Agent {
	// Proof scripts run as another user on this box: close the work
	// directory (identity, spool) to them. Root only, which is when they
	// do; a developer's own directory is left as it is.
	if os.Geteuid() == 0 {
		_ = os.Chmod(cfg.WorkDir, 0o700) // #nosec G302 -- a directory needs x
	}
	// A spool that cannot be opened is not fatal: an agent that still
	// runs scans and reports them live is far better than one that
	// refuses to start. What is lost is the crash-safety, so it is
	// said out loud rather than discovered later.
	sp, err := spool.Open(cfg.SpoolDir())
	if err != nil {
		log.Printf("WARNING: no spool at %s (%v) — results will not survive "+
			"a crash between finishing a scan and reporting it",
			cfg.SpoolDir(), err)
	}
	a := &Agent{
		started: time.Now(),
		cfg:     cfg,
		sp:      sp,
		running: map[int]string{},
		cancels: map[int]context.CancelCauseFunc{},
		acks:    map[int]struct{}{},
		bootID:  newBootID(),
		// Created disabled. Nothing is kept until Oddjob says so on
		// a heartbeat, so the ordinary case costs an atomic load.
		dbg: debuglog.New(),
		// One until the host has been looked at, which happens in
		// Run. Starting at anything higher would have the first
		// heartbeat claim slots nothing has checked for.
		cap_:   1,
		capWhy: "not assessed yet",
		cli:    client.New(cfg.Server, cfg.CallbackKey, cfg.Insecure),
		// Buffered depth 1: a wake that arrives while one is already
		// pending is the same wake. Blocking the caller — which is an
		// inbound HTTP handler — would be worse.
		wake: make(chan struct{}, 1),
		bw:   blockwatch.New(),
		// The decoy page. Nothing is served until a register response
		// says to (on by default), and Apply there is what starts it.
		welcome: &welcome.Server{},
	}
	// The HTTP fetcher feeds the block tracker. Wired here, the way
	// AssetsHeld and Parallelism are: browserfetch is a leaf package
	// and must not import the agent, so it exposes a hook var and the
	// agent points it at its own tracker. Nil-safe by default.
	browserfetch.Observe = a.bw.Observe
	// A crawl asks Oddjob which bundles it already has before
	// fetching any, so a re-crawl does not re-request hundreds of
	// unchanged files from the client and their CDNs. Wired here, the
	// way Parallelism is: a task runner takes (ctx, args, workDir)
	// and has nowhere to be handed a client.
	tasks.AssetsHeld = a.cli.HeldAssets
	// A proof that authenticates carries a placeholder, not the
	// credential: the value stays on the server until the task runs
	// and is fetched here, once, over this agent's own identity.
	// Wired the same way and for the same reason -- and nil is the
	// safe answer, which `runPoc` reads as "could not test".
	tasks.TaskSecret = a.cli.TaskSecret
	tasks.ValidationSecret = a.cli.ValidationSecret
	// A repository's address and credential, and the way its objects go
	// home: the same rule, for the same reason.
	tasks.RepoSource = a.cli.RepoSource
	tasks.RepoPart = a.cli.RepoPart
	// And a recorded sign-in, whose steps are fetched the same way for
	// the same reason: its values must not sit in `agent_tasks.args`,
	// which the tasks list renders in full. Each reply is bound to the
	// nonce of the request that asked for it, so one fetch is one spend.
	tasks.ReplayPlan = a.cli.ReplayPlanFor
	tasks.ReplayStep = a.cli.FetchSessionStep
	tasks.BrowserSession = a.cli.BrowserSession
	return a
}

// VerifyServer checks an inbound call against the server this agent
// pinned at enrollment.
//
// Lives on the Agent rather than being satisfied by *Identity
// directly, for two reasons that both bit:
//
// A typed nil wrapped in an interface is not nil. Handing callin an
// `*Identity` that happened to be nil produced a non-nil Verifier
// whose nil check passed and which then panicked on the first inbound
// request — a crash reachable by anyone who could open the port.
//
// And the identity does not exist when the listener is built: it is
// created during enrollment, which happens later. Capturing it at
// construction meant capturing nothing, permanently. Read here, under
// the lock, it is whatever the agent currently has.
func (a *Agent) VerifyServer(method, path string, body []byte,
	ts, nonce, sig string) bool {
	a.mu.Lock()
	id := a.id
	a.mu.Unlock()
	if id == nil {
		return false
	}
	return id.VerifyServer(method, path, body, ts, nonce, sig)
}

// Wake asks the loop to poll now instead of at the next heartbeat.
// Safe to call from the inbound API.
func (a *Agent) Wake() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// Status is what the inbound API reports.
func (a *Agent) Status() map[string]any {
	// Outside the lock: these are local file reads, and there is no
	// reason to hold up a task-completion callback for them. No public
	// address lookup here — status is polled, and that request belongs
	// to registration.
	hp := recon.DetectHostPlatform()

	a.mu.Lock()
	defer a.mu.Unlock()
	priv, advice := tools.RawSocketCapable()
	return map[string]any{
		"name":    a.cfg.Name,
		"version": config.Version,
		// The binary's OS, then the machine's. Both, because the
		// interesting case is when they disagree.
		"platform":            runtime.GOOS,
		"host_platform":       hp.Host,
		"host_platform_label": hp.String(),
		"container":           hp.Container,
		"arch":                runtime.GOARCH,
		"privileged":          priv,
		"privilege":           advice,
		"busy":                a.busy,
		"current_task":        a.current,
		"owed_results":        a.owed(),
		"proxy_allowed":       a.cfg.Proxy,
		"proxy_tunnel_up":     a.proxy != nil && a.proxy.Connected(),
		"server":              a.cfg.Server,
	}
}

// ipv6Every is how often a running agent asks again.
const ipv6Every = 15 * time.Minute

// checkIPv6 finds out whether this host's IPv6 works and tells the
// runners, which leave IPv6 targets untested when it does not.
func (a *Agent) checkIPv6(ctx context.Context) {
	ask := func() recon.IPv6 {
		return recon.CheckIPv6(ctx, a.cfg.IPv6, a.cfg.PublicIPURL, a.cfg.Server)
	}
	v := ask()
	if last := a.ipv6.Load(); !v.OK && last != nil && last.OK {
		// It worked last time. One lost packet must not hold back every
		// IPv6 task until the next check.
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Second):
			v = ask()
		}
	}
	if ctx.Err() != nil {
		return // cut short: not an answer
	}
	if was := a.ipv6.Swap(&v); was == nil || *was != v {
		log.Printf("ipv6: %s", v)
	}
	tasks.SetIPv6(v)
}

func (a *Agent) watchIPv6(ctx context.Context) {
	t := time.NewTicker(ipv6Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.checkIPv6(ctx)
		}
	}
}

func (a *Agent) ipv6Report() client.IPv6 {
	v := a.ipv6.Load()
	if v == nil {
		return client.IPv6{}
	}
	return client.IPv6{OK: &v.OK, Outbound: v.Outbound, Note: v.Note}
}

// Register announces the agent, installing the baseline tools first so
// the inventory it reports is the one it will actually have.
func (a *Agent) Register(ctx context.Context) error {
	priv, advice := tools.RawSocketCapable()
	log.Printf("privilege: %s", advice)

	host, _ := hostname()

	// Worked out once, not per announce. announce() runs twice — before
	// and after tool install — and the address lookup is a request to a
	// third party: repeating it would double the exposure for an answer
	// that cannot have changed in the meantime.
	hp := recon.DetectHostPlatform()
	log.Printf("host: %s — %s", hp, hp.HostWhy)
	addr := recon.OutboundAddress(ctx, a.cfg.PublicIPURL)
	log.Printf("address: %s", addr)
	a.checkIPv6(ctx)

	announce := func(note string) error {
		a.mu.Lock()
		missing := make(map[string]string, len(a.missing))
		for k, v := range a.missing {
			missing[k] = v
		}
		a.mu.Unlock()
		// After `addr`, because the name is a lookup OF that
		// address and there is nothing to ask without one.
		name := recon.PublicName(ctx, addr.IP)
		canBind, bindKnown, bindWhy := tools.PrivilegedBindCapable()
		resp, err := a.cli.Register(ctx, client.RegisterReq{
			Platform:     runtime.GOOS,
			Arch:         runtime.GOARCH,
			Version:      config.Version,
			Hostname:     host,
			Privileged:   priv,
			Tools:        capabilities(ctx),
			MissingTools: missing,
			RunnerKinds:  tasks.Kinds(),
			CallInURL:    a.cfg.Advertise,
			// Platform above stays runtime.GOOS — a server picking a
			// binary or an install snippet needs the binary's OS, not
			// the machine's. HostPlatform is the field that answers
			// "which of these is the Windows box", and the two are
			// sent side by side rather than one overwriting the other.
			OutboundIP:       addr.IP,
			OutboundIPSource: addr.Source,
			OutboundIPNote:   addr.Note,
			IPv6:             a.ipv6Report(),
			// What that address is CALLED, asked of a public
			// resolver rather than the host's. The host's answer is
			// about its own network -- an internal name, or an AWS
			// `ip-10-0-1-7` -- and the question is what the client
			// sees when our traffic reaches them.
			PublicName:     name.Name,
			PublicNameNote: name.Note,
			// Whether this host can hold a port below 1024. Reported
			// so Oddjob can say so while a listener port is being
			// CHOSEN, rather than letting the operator find out from
			// `bind: permission denied` long afterwards.
			CanBindPrivileged:      canBind,
			CanBindPrivilegedKnown: bindKnown,
			BindNote:               bindWhy,
			Interfaces:             recon.InterfaceIPs(),
			HostPlatform:           hp.Host,
			HostPlatformSource:     hp.HostWhy,
			Container:              hp.Container,
			// One per process: the server counts restarts by it
			// (one start registers twice). LastExit is how the
			// previous process ended, "" if it ended cleanly.
			BootID:   a.bootID,
			LastExit: a.lastExitNote(),
		})
		if err != nil {
			return err
		}
		// Bring the decoy page in line with what the server just said.
		// Done on every register so toggling it or moving its port in
		// the ghost settings takes effect on the next reconnect, and
		// idempotent so the usual unchanged config rebinds nothing.
		a.welcome.Apply(resp.WelcomeEnabled, resp.WelcomePort)
		if note != "" {
			log.Printf("registered as agent %d on project %s (%s)",
				resp.AgentID, resp.Project, note)
		}
		return nil
	}

	// Announce before installing anything. Provisioning a bare Windows
	// box through chocolatey takes minutes, and registering only at
	// the end meant the server knew nothing about the agent for all of
	// it -- the UI showed "awaiting first contact" for a host that was
	// in fact working. Registration is idempotent, so saying it twice
	// costs nothing and the second one carries the real inventory.
	if err := announce(""); err != nil {
		log.Printf("initial announce failed (%v) — continuing; the "+
			"registration after tool install is the one that matters", err)
	}

	log.Printf("ensuring baseline tools: %v", tools.Baseline)
	// What could not be had, and why. Reported to the server so it can
	// stop handing this agent work it cannot do: a task that fails for
	// a missing tool costs three dispatches and tells the operator
	// nothing they could act on.
	missing := map[string]string{}
	// Everything we install goes in the ledger, so retirement can undo
	// exactly what this Ghost did and leave alone what it found.
	var added []retire.Entry
	for _, r := range tools.Ensure(ctx, tools.Baseline, tools.Privileged()) {
		switch r.Action {
		case "installed":
			log.Printf("  installed %s %s", r.Tool, r.Version)
			added = append(added, retire.Entry{
				Tool: r.Tool, Action: r.Action, Version: r.Version,
				Via: r.Via, Pkg: r.Pkg, Path: r.Path})
		case "present":
			log.Printf("  %s already present (%s)", r.Tool, r.Version)
		default:
			// Not fatal. An agent with six of seven tools can still do
			// six of seven jobs, and the server is told which.
			log.Printf("  %s: %s — %s", r.Tool, r.Action, r.Detail)
			why := r.Detail
			if why == "" {
				why = r.Action
			}
			missing[r.Tool] = why
		}
	}
	a.mu.Lock()
	a.missing = missing
	a.mu.Unlock()
	if err := retire.RecordInstalls(a.cfg.WorkDir, added); err != nil {
		// Not fatal, but say it loudly: an unrecorded install is a tool
		// left on somebody's host after the engagement ends, and the
		// Ghost will no longer know it put it there.
		log.Printf("WARNING: could not record installed tools (%v) — these "+
			"will NOT be cleaned up automatically on retirement", err)
	}

	// Again, now that the inventory is true.
	return announce("ready")
}

// ensureIdentity loads this agent's keypair, or trades an enrollment
// token for one.
//
// Done before anything else talks to the server, because from here on
// every request is signed with it.
func (a *Agent) ensureIdentity(ctx context.Context) error {
	path := a.cfg.IdentityPath()
	id, err := identity.Load(path)
	if err != nil {
		// A corrupt identity is not something to paper over by
		// generating a new one: the server knows the old public key,
		// so a silent replacement would just fail to authenticate
		// with a confusing message.
		return fmt.Errorf("%s exists but cannot be read (%w) — move it "+
			"aside and enroll this agent again", path, err)
	}
	if id != nil {
		a.id = id
		a.cli.UseIdentity(id)
		if id.CanSeal() {
			log.Printf("identity: agent %d on %s, pinned, channel sealed",
				id.AgentID, id.Project)
		} else {
			// Said every time rather than once: an agent reporting a
			// client's findings in the clear should be noisy about it.
			log.Printf("WARNING: agent %d on %s has no key-agreement key — "+
				"results travel unsealed, protected only by whatever TLS "+
				"is between here and the server. Re-enroll to fix.",
				id.AgentID, id.Project)
		}
		return nil
	}

	if a.cfg.EnrollToken == "" {
		if a.cfg.CallbackKey != "" {
			// An older agent, or one deliberately run on a key. It
			// still works; it is simply not the stronger scheme.
			log.Printf("no identity — authenticating with the callback key")
			return nil
		}
		return fmt.Errorf("nothing to authenticate with: pass --enroll with " +
			"the token Oddjob showed when this agent was created")
	}

	priv, pub, err := identity.Generate()
	if err != nil {
		return fmt.Errorf("generating a keypair: %w", err)
	}
	kexPriv, kexPub, err := identity.GenerateKex()
	if err != nil {
		return fmt.Errorf("generating a key-agreement pair: %w", err)
	}
	log.Printf("enrolling with a one-time token")
	resp, err := a.cli.Enroll(ctx, a.cfg.EnrollToken, pub, kexPub)
	if err != nil {
		return fmt.Errorf("enrolling: %w", err)
	}
	if !resp.Sealing || resp.ServerKexPublicKey == "" {
		// The token is spent either way, so this cannot be retried —
		// but running on would mean sending a client's scan results
		// over a channel this agent was built to encrypt. Stopping
		// with the reason is the better failure.
		return fmt.Errorf(
			"enrolled as agent %d, but the server did not establish an "+
				"encrypted channel (sealing=%v). Refusing to run: results "+
				"would travel unsealed. The server is likely older than "+
				"this agent", resp.AgentID, resp.Sealing)
	}
	id, err = identity.New(path, identity.File{
		AgentID: resp.AgentID, Project: resp.Project, Server: a.cfg.Server,
		PrivateKey: priv, PublicKey: pub,
		ServerPublicKey:    resp.ServerPublicKey,
		KexPrivateKey:      kexPriv,
		KexPublicKey:       kexPub,
		ServerKexPublicKey: resp.ServerKexPublicKey,
		ConnectionMode:     resp.ConnectionMode,
		EnrolledAt:         time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		// The exchange succeeded and the token is now burned, so a
		// failure to persist means this agent cannot be recovered
		// without enrolling again. Say exactly that.
		return fmt.Errorf("enrolled as agent %d but could not save the "+
			"identity to %s (%w) — the token is spent, so enroll again "+
			"once the path is writable", resp.AgentID, path, err)
	}
	a.id = id
	a.cli.UseIdentity(id)
	log.Printf("enrolled as agent %d on %s; this agent now only accepts "+
		"tasking from this Oddjob", resp.AgentID, resp.Project)
	return nil
}

// Run is the main loop. It returns only when ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Everything logged from here on is also kept in memory, but only
	// while Oddjob has debug on for this agent -- until then the
	// buffer discards. Teed, never redirected: a ghost that stopped
	// printing to its own stderr while being debugged would make the
	// one case you are investigating the one case you cannot watch
	// from the host.
	//
	// Set here rather than in New so that constructing an Agent has
	// no effect on the process's global logger.
	if a.dbg != nil {
		a.logw = a.dbg.Tee(os.Stderr)
		log.SetOutput(a.logw)
	}
	// Take the decoy page down when the loop exits, so a shut-down Ghost
	// stops answering on the port and a stale decoy cannot outlive it.
	defer a.welcome.Stop()
	// Clear any jailed-shell iptables chains a previous process left behind.
	// A crash or hard kill skips the per-session teardown, and a stale REJECT
	// chain would silently keep caging a uid this process may reuse. Only
	// when host shells are on, so the feature touches iptables nowhere else.
	if a.cfg.HostShell && shell.HostShellSupported() {
		shell.SweepStaleJails()
	}
	// How the last process ended, read before this one overwrites
	// the evidence. Said to the server at registration and attached
	// to every task the last process left open, so "this ghost is
	// being OOM-killed" is visible from Oddjob rather than only from
	// dmesg on the host.
	prev, havePrev := readRunState(a.cfg.WorkDir)
	var orphanKinds []string
	if a.sp != nil {
		if open, err := a.sp.Orphaned(); err == nil {
			for _, e := range open {
				orphanKinds = append(orphanKinds, e.Kind)
			}
		}
	}
	exit := lastExitNote(prev, havePrev, orphanKinds)
	a.mu.Lock()
	a.lastExit = exit
	a.mu.Unlock()
	if exit != "" {
		log.Printf("last exit: %s", exit)
	}
	writeRunState(a.cfg.WorkDir, runState{BootID: a.bootID,
		PID: os.Getpid(), Started: a.started, At: time.Now().UTC(),
		MemFree: capacity.Unknown})
	// Any return from Run is this process ending on its own terms:
	// shutdown, retirement, a registration it gave up on. Only a kill
	// leaves the file behind.
	defer clearRunState(a.cfg.WorkDir)

	if err := a.ensureIdentity(ctx); err != nil {
		return err
	}
	if err := a.registerWithRetry(ctx); err != nil {
		return err
	}

	// Before taking anything new: whatever is owed from last time.
	a.drain(ctx)

	// What this host can stand. The masscan probe runs ONCE, here,
	// because it is the only part that puts packets on the wire and
	// the answer does not change with load; cores and memory are
	// re-read on a timer below, which is what makes the tuning live.
	first := capacity.Measure(ctx, true, a.cfg.Parallel)
	a.mu.Lock()
	// Seeded, not just reported: this is the other half of the clamp,
	// and without it the first heartbeat's number from Oddjob would be
	// taken unclamped -- which is exactly the window in which a host
	// picks up six tasks it cannot hold.
	a.capMeasured, a.capMeasuredWhy = first.Parallel, first.Reason
	a.cap_, a.capWhy = first.Parallel, first.Reason
	a.mu.Unlock()
	log.Printf("capacity: %d simultaneous task(s) — %s",
		first.Parallel, first.Reason)
	if first.MasscanRate > 0 {
		log.Printf("masscan sustained %d pps to a discard range locally. "+
			"That is this host's send path, NOT the path to any target.",
			first.MasscanRate)
	}

	retune := time.NewTicker(60 * time.Second)
	defer retune.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-retune.C:
				a.retune(ctx)
			}
		}
	}()

	go a.watchIPv6(ctx)

	// Periodic janitor: removes orphaned temp files older than an hour.
	go a.janitor(ctx)

	// Reap orphaned child processes (Chrome zombies from screenshot tasks).
	go a.reapChildren(ctx)

	tick := time.NewTicker(a.cfg.Heartbeat)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			return nil
		case <-tick.C:
		case <-a.wake:
		}

		a.drain(ctx)

		resp, err := a.beat(ctx)
		if err != nil {
			// Keep beating. A server restart or a brief network outage
			// must not end the agent — it is typically on a host nobody
			// will log back into for days.
			log.Printf("heartbeat: %v", err)
			// ...but not forever. "Nobody will log back into it for
			// days" is the same sentence as "nobody will remove it
			// when the engagement ends".
			if silent, over := a.tooLongSilent(); over {
				a.retire(ctx, fmt.Sprintf(
					"no contact with Oddjob for %s (limit %s)",
					silent.Round(time.Minute), a.cfg.MaxSilence), false)
				return nil
			}
			continue
		}
		// Reached the server. The clock is on disk, not in memory: a
		// Ghost crash-looping on a stranded host would otherwise reset
		// it on every start and never time out.
		retire.TouchContact(a.cfg.WorkDir)
		if resp.Shutdown {
			// Killed from Oddjob.
			reason := resp.Reason
			if reason == "" {
				reason = "killed from Oddjob"
			}
			a.retire(ctx, reason, true)
			return nil
		}
		a.onHeartbeat(ctx, resp)
		// `tasks` when the server sends it, falling back to the
		// single `task` so this still works against one that predates
		// handing out more than one.
		batch := resp.Tasks
		if len(batch) == 0 && resp.Task != nil {
			batch = []client.Task{*resp.Task}
		}
		for i := range batch {
			a.dispatch(ctx, batch[i])
		}
	}
}

// dispatch starts one task in its own goroutine and returns a channel
// closed once it has finished, been reported, and given its slot back.
// Run ignores the channel; a test waits on it.
func (a *Agent) dispatch(ctx context.Context, t client.Task) <-chan struct{} {
	fin := make(chan struct{})
	// Its own context, so Oddjob can stop THIS task without touching the
	// others. A child of the agent's: shutting the agent down still ends
	// every task, with a cause that is not tasks.ErrCancelled and so is
	// not reported as an operator's cancel.
	tctx, tcancel := context.WithCancelCause(ctx)
	a.mu.Lock()
	a.running[t.ID] = t.Kind
	if a.cancels == nil {
		a.cancels = map[int]context.CancelCauseFunc{}
	}
	a.cancels[t.ID] = tcancel
	a.busy, a.current = true, t.ID
	a.mu.Unlock()
	go func() {
		defer close(fin)
		defer func() {
			a.mu.Lock()
			delete(a.running, t.ID)
			delete(a.cancels, t.ID)
			a.busy = len(a.running) > 0
			if !a.busy {
				a.current = 0
			} else {
				for id := range a.running {
					a.current = id
					break
				}
			}
			a.mu.Unlock()
			// Ask for the next one straight away rather than waiting
			// out a heartbeat interval: a queue of four hundred lookups
			// should not take an extra eight seconds per task to get
			// through.
			a.Wake()
		}()
		// Released after the result is reported, never before:
		// cancelling the context of a task that has finished is a
		// no-op, and a context leaked per task is not.
		defer tcancel(nil)
		a.execute(ctx, tctx, &t)
	}()
	return fin
}

// beat checks in and reports what this agent is doing.
//
// State is read from the agent rather than passed in, so the beats
// sent while working and the one sent from the idle loop cannot
// disagree about what this agent is doing.
// notePressure logs when the host starts or stops holding off, and
// not on every beat between. A 15-second heartbeat on a host that
// stays starved for an hour is otherwise 240 identical lines, which
// buries the one that said when it began.
//
// Keyed on what the state IS, not on the sentence describing it.
// That was the bug: the sentence carries the live percentage, so
// "18% memory free" and "19% memory free" are different strings and
// every tick of the figure read as a state change. The comment above
// has always said "not on every beat between" and the code did the
// opposite -- 590 holding-off lines against 132 cleared ones in one
// sample, when the two should be roughly equal, and 74% of the whole
// debug log was this one message repeating.
//
// `key` is "" when nothing is wrong, "memory" or "cpu" otherwise, so
// a host that runs out of memory and then of CPU still says so.
func (a *Agent) notePressure(key, reason string) {
	a.mu.Lock()
	changed := a.pressure != key
	a.pressure = key
	a.pressureOn = key != ""
	a.mu.Unlock()
	if !changed {
		return
	}
	if key == "" {
		log.Printf("capacity: pressure cleared, taking work again")
	} else {
		log.Printf("capacity: %s", reason)
	}
}

func (a *Agent) beat(ctx context.Context) (*client.HeartbeatResp, error) {
	a.mu.Lock()
	ids := make([]int, 0, len(a.running))
	kinds := make([]string, 0, len(a.running))
	for id, kind := range a.running {
		ids = append(ids, id)
		kinds = append(kinds, kind)
	}
	sort.Ints(ids)
	sort.Strings(kinds)
	acked := make([]int, 0, len(a.acks))
	for id := range a.acks {
		acked = append(acked, id)
	}
	sort.Ints(acked)
	// Named `allowed`, not `capacity`: the package of that name is
	// called just below, and a local would shadow it.
	first, allowed, why := a.current, a.cap_, a.capWhy
	a.mu.Unlock()

	free := allowed - len(ids)
	if free < 0 {
		free = 0
	}

	// A slot is not the only thing that can run out. `capacity` is
	// re-derived on a timer and floors at one, so a host down to its
	// last few megabytes still reports a slot free and still takes
	// work -- which is how three hosts in this fleet were driven to
	// the point of not completing an SSH banner exchange while their
	// agent cheerfully asked for more.
	//
	// Asked here, on the beat, because this is the moment the server
	// decides what to hand over. `ready: false` is honoured whether
	// or not an operator has set a per-ghost override, while
	// `slots_free` is skipped when one is set -- so the veto has to
	// travel on `ready` to be a veto at all.
	a.mu.Lock()
	wasBlocked, heapWasBlocked := a.pressureOn, a.agentMemOn
	a.mu.Unlock()
	pres := capacity.Check(ctx, wasBlocked, a.cfg.WorkDir)

	// The agent's own memory, which the host figures cannot see
	// coming: an in-process crawl grows this heap for minutes after
	// it was claimed, and when the kernel kills the agent for it
	// every task in flight goes too. Near the soft limit, take
	// nothing more until the collector has brought it back down.
	agentMB, limitMB := capacity.AgentMemoryMB()
	heapBlocked, heapWhy := capacity.AgentPressure(agentMB, limitMB, heapWasBlocked)
	a.mu.Lock()
	a.agentMemOn = heapBlocked
	if len(ids) == 0 && agentMB > 0 {
		a.agentBaseMB = agentMB
	}
	base := a.agentBaseMB
	a.mu.Unlock()

	switch {
	case pres.Blocked:
		free = 0
		why = pres.Reason
		a.notePressure(pres.Key, pres.Reason)
	case heapBlocked:
		free = 0
		why = heapWhy
		a.notePressure("agent-memory", heapWhy)
	default:
		a.notePressure("", "")
	}

	// Left for the next process to find if this one is killed before
	// it can say anything -- see runstate.go.
	writeRunState(a.cfg.WorkDir, runState{
		BootID: a.bootID, PID: os.Getpid(), Started: a.started,
		At: time.Now().UTC(), AgentMB: agentMB, LimitMB: limitMB,
		MemFree: pres.MemFree, Running: kinds,
	})

	resp, err := a.cli.Heartbeat(ctx, client.HeartbeatReq{
		Ready:          free > 0,
		RunningTask:    first,
		RunningTasks:   ids,
		SlotsFree:      free,
		Capacity:       allowed,
		CapacityReason: why,
		// Two reasons a kind cannot run here, reported as one list
		// because the server does one thing with it: skip the kind
		// when choosing work. `capacity` answers "this host cannot
		// hold it"; `tasks.Unsupported` answers "this host has not
		// got what it needs" -- today, a browser. Sorted, so a
		// heartbeat that says the same thing looks the same.
		CannotRun: cannotRun(kinds, base),
		// What became of the ports it was told to hold. Sent on the
		// beat AFTER the one that asked, which is seconds -- the
		// row says `pending` until then, and that is the honest
		// state rather than an optimistic "listening".
		Listeners: a.listenerReport(),
		CPUIdle:   pres.CPUIdle,
		MemFree:   pres.MemFree,
		DiskFree:  pres.DiskFree,
		// Hosts this Ghost has seen answer and then refuse, or recover.
		// Baseline-gated inside the tracker, so a host that never
		// answered is never in here.
		Blocked: a.bw.Reports(),
		// This host's own consent, so Oddjob can say why a tunnel it
		// switched on is not coming up. See proxy.go.
		ProxyAllowed: a.cfg.Proxy,
		// Cancels acted on since the last beat that got through.
		CancelAcked: acked,
		// Whether this Ghost will open an interactive shell on its own
		// box: the operator's switch AND whether this build can, so the
		// server only offers the terminal where it will actually open.
		HostShell: a.cfg.HostShell && shell.HostShellSupported(),
		IPv6:      a.ipv6Report(),
	})
	if err == nil {
		// Heard: drop exactly what was sent. An id acked while this
		// beat was in flight stays for the next one.
		a.mu.Lock()
		for _, id := range acked {
			delete(a.acks, id)
		}
		a.mu.Unlock()
	}
	return resp, err
}

// cannotRun is every kind this ghost should not be offered, from
// both reasons it can be true of one. Deduplicated, because a host
// that is both too small for a browser and has not got one would
// otherwise say so twice.
//
// `running` is the kind of each task in flight and `agentBaseMB` the
// agent's idle memory, so that what is already claimed -- above all an
// in-process crawl still growing -- is charged before more is offered.
func cannotRun(running []string, agentBaseMB int) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range append(capacity.CannotRunWith(running, agentBaseMB),
		tasks.Unsupported()...) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	// The heavy child scanners against the container's memory LIMIT,
	// counting the full cost of the ones already running rather than
	// what they hold so far -- see capacity.ChildOverBudget.
	for _, k := range capacity.ChildOverBudget() {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// onHeartbeat applies everything the server said, before any work
// from the same response is dispatched.
//
// One method rather than three calls in the loop so that "is this
// wired in" is a single question with a single answer. Three calls
// inline were three chances for one of them to be dropped in a merge
// and for no test to notice, which is how `reclaimLogger` could have
// been written, tested and still never run.
//
// Order matters: the logger is taken back FIRST. A katana task
// started on an earlier beat may have pointed the process logger at
// io.Discard, and everything after this -- the lines adoptDebug
// writes, the drain it ships, every line any of it logs -- is
// writing into a hole until it is put back.
func (a *Agent) onHeartbeat(ctx context.Context, resp *client.HeartbeatResp) {
	a.reclaimLogger()
	// Before anything else: an operator waiting on a Cancel button is
	// waiting on this, and a stopped task frees its slot for whatever
	// this same response hands out.
	a.applyCancels(resp.Cancel)
	a.adoptServerParallel(resp.MaxParallel)
	a.adoptDebug(ctx, resp.Debug)
	a.adoptListeners(ctx, resp.Listeners)
	a.adoptHostShells(ctx, resp.HostShells)
	a.adoptJailShells(ctx, resp.JailShells)
	a.adoptBrowsers(ctx, resp.Browsers)
	a.adoptProxy(ctx, resp.ProxyEnabled)
	a.adoptOutboundIP(resp.OutboundIP)
}

// applyCancels stops each running task Oddjob has asked to stop.
//
// The task's context is cancelled with tasks.ErrCancelled as the cause,
// and everything else follows from that inside the task's own
// goroutine: a child scanner's process group gets SIGTERM and then
// SIGKILL (tasks.stopGracefully), an in-process runner returns on its
// context, a callback listener closes without waiting out its window,
// and tasks.Run reports the result as `cancelled` with whatever partial
// output there was. Its slot and its memory budget are released when
// that goroutine returns, exactly as on a normal finish -- there is no
// second path to keep in step with the first.
//
// Idempotent, and every id is acked whether or not it was running
// here: a task that has already finished, or that this process never
// received (a restart in between), has nothing to stop, and saying so
// is what stops the server resending it. Cancelling twice is a no-op;
// a CancelCauseFunc keeps the first cause.
func (a *Agent) applyCancels(ids []int) {
	if len(ids) == 0 {
		return
	}
	a.mu.Lock()
	// Lazily, for an Agent a test built by hand rather than with New.
	if a.acks == nil {
		a.acks = map[int]struct{}{}
	}
	var stopped, unknown []int
	for _, id := range ids {
		if cancel, ok := a.cancels[id]; ok {
			cancel(tasks.ErrCancelled)
			stopped = append(stopped, id)
		} else {
			unknown = append(unknown, id)
		}
		a.acks[id] = struct{}{}
	}
	a.mu.Unlock()
	for _, id := range stopped {
		log.Printf("task %d: cancelled from Oddjob — stopping it", id)
	}
	if len(unknown) > 0 {
		log.Printf("cancel for task(s) %v: not running here (finished, or "+
			"never received) — acknowledged, nothing to stop", unknown)
	}
}

// adoptOutboundIP re-baselines the block tracker when Oddjob reports a
// different outbound address for this Ghost -- an IP cycle, which the
// server does for it when a host starts blocking. The blocks were seen
// from the old address; the host is now retried from the new one.
func (a *Agent) adoptOutboundIP(ip string) {
	if ip == "" {
		return
	}
	a.mu.Lock()
	changed := a.outboundIP != "" && a.outboundIP != ip
	a.outboundIP = ip
	a.mu.Unlock()
	if changed {
		lifted := a.bw.Rebaseline()
		log.Printf("outbound address is now %s — re-baselining %d blocked "+
			"host(s)", ip, len(lifted))
	}
}

// adoptProxy opens or closes the SOCKS tunnel to match both switches:
// Oddjob's, from this beat, and this agent's own --proxy.
//
// Reconciled every beat, like the listeners, so an agent that was
// offline while proxying was switched on or off is right within one
// beat of coming back. Switching it off in Oddjob also drops the
// tunnel from the server end at once; this is what stops the agent
// redialling.
func (a *Agent) adoptProxy(ctx context.Context, serverOn bool) {
	want := serverOn && a.cfg.Proxy
	if serverOn && !a.cfg.Proxy {
		if !a.proxyDeclined {
			a.proxyDeclined = true
			log.Printf("proxy: Oddjob has proxying on for this ghost, but it " +
				"was started without --proxy / GHOST_PROXY=1 — not dialling. " +
				"Both switches are required")
		}
	} else {
		a.proxyDeclined = false
	}
	a.mu.Lock()
	p, id := a.proxy, a.id
	a.mu.Unlock()
	if p == nil {
		if !want {
			// Never asked for: allocate nothing, dial nothing.
			return
		}
		if id == nil {
			// Callback-key agents have no identity to sign the upgrade
			// with, and the server will not accept one unsigned. Said
			// once, through the same flag, rather than every beat.
			if !a.proxyDeclined {
				a.proxyDeclined = true
				log.Printf("proxy: switched on in Oddjob, but this agent " +
					"has no enrolled identity to sign the tunnel with — " +
					"re-enroll it to proxy")
			}
			return
		}
		p = newProxyTunnel(func(dctx context.Context) (tunnelConn, error) {
			return socksrelay.Dial(dctx, a.cfg.Server, id, a.cfg.Insecure)
		})
		a.mu.Lock()
		a.proxy = p
		a.mu.Unlock()
	}
	p.Set(ctx, want)
}

// adoptListeners makes the ports this Ghost holds match what Oddjob
// asked for.
//
// Reconciled against the WHOLE desired set on every beat rather than
// driven by commands. An agent that was offline for an hour missed
// every command sent in it, so its ports would be whatever the last
// message it happened to receive said -- which is the state nobody
// can reason about. A full list makes a reconnecting agent correct
// within one beat whatever it missed.
//
// Ports already held are left alone. Rebinding on every beat would
// drop every shell on them every few seconds, which is the one thing
// this feature exists to prevent.
func (a *Agent) adoptListeners(ctx context.Context, want []shell.Spec) {
	a.mu.Lock()
	m := a.shells
	a.mu.Unlock()
	if m == nil {
		if len(want) == 0 {
			// Nothing asked for and nothing held: do not dial, do
			// not allocate. A Ghost with no listeners should look
			// in netstat exactly like one that has never heard of
			// them.
			return
		}
		m = shell.NewManager(func(dctx context.Context) (shell.Transport, error) {
			return socksrelay.DialPath(dctx, a.cfg.Server,
				socksrelay.ShellPath, a.id, a.cfg.Insecure)
		})
		a.mu.Lock()
		a.shells = m
		a.mu.Unlock()
	}
	m.Reconcile(ctx, want)
}

// adoptHostShells opens the interactive shells Oddjob has asked this
// Ghost to put on its own box, by session id.
//
// The same reconcile model as adoptListeners, sharing its manager and
// tunnel -- a host shell is another stream on the same socket home. It
// is gated on this host's OWN switch as well as the server's request:
// the server only asks a Ghost that reported it will serve one, but a
// Ghost does not open a shell its operator turned off on the strength
// of what a server says. Same principle as --parallel and --proxy -- a
// limit set by whoever deployed the agent is one a remote operator, or
// a compromised server, cannot override.
func (a *Agent) adoptHostShells(ctx context.Context, want []int) {
	if !(a.cfg.HostShell && shell.HostShellSupported()) {
		return
	}
	a.mu.Lock()
	m := a.shells
	a.mu.Unlock()
	if m == nil {
		if len(want) == 0 {
			// Nothing asked for and no tunnel: do not dial. A Ghost with
			// no shells looks like one that never heard of them.
			return
		}
		m = shell.NewManager(func(dctx context.Context) (shell.Transport, error) {
			return socksrelay.DialPath(dctx, a.cfg.Server,
				socksrelay.ShellPath, a.id, a.cfg.Insecure)
		})
		a.mu.Lock()
		a.shells = m
		a.mu.Unlock()
	}
	m.ReconcileHostShells(ctx, want)
}

// adoptBrowsers opens (and closes) the browsers a recording has asked
// this Ghost for.
//
// A browser is not a shell and is not a listener: it binds no port and
// holds no PTY, so the host-shell switch does not govern it. What governs
// it is the server's request, which is only made after an operator with
// `user` on the project created a recording job -- and the browser is
// confined to that job's origin by the driver itself.
//
// The manager is shared with the shells because the TUNNEL is: a browser
// is another stream home, and the tunnel is dialled when this is the first
// thing wanted, exactly as for a host shell.
func (a *Agent) adoptBrowsers(ctx context.Context, want []client.BrowserSpec) {
	a.mu.Lock()
	m := a.shells
	anyShells := m != nil
	a.mu.Unlock()
	if !anyShells && len(want) == 0 {
		// Nothing asked for and no tunnel: do not dial one to close
		// nothing.
		return
	}
	if !anyShells {
		m = shell.NewManager(func(dctx context.Context) (shell.Transport, error) {
			return socksrelay.DialPath(dctx, a.cfg.Server,
				socksrelay.ShellPath, a.id, a.cfg.Insecure)
		})
		a.mu.Lock()
		a.shells = m
		a.mu.Unlock()
	}
	specs := make([]shell.BrowserSpec, 0, len(want))
	if a.id != nil && a.id.CanSeal() {
		key, err := a.id.SealKey()
		if err == nil {
			for _, w := range want {
				// The binary, the wrapper and the engine are THIS Ghost's
				// settings, copied in here and never taken from the
				// heartbeat: a server that could name a binary could name
				// one outside the sandbox.
				specs = append(specs, shell.BrowserSpec{Stream: w.Stream, Origin: w.Origin,
					Nonce: w.Nonce, AgentID: a.id.AgentID, Key: key,
					AllowInvalidTLS: w.AllowInvalidTLS,
					Browser:         a.cfg.Browser,
					Prefix:          a.cfg.DisplayPrefix})
			}
		}
	}
	m.ReconcileBrowser(ctx, specs)
}

// adoptJailShells opens the JAILED terminals Oddjob has asked this Ghost to
// put on its own box: a host shell whose egress the Ghost confines to one
// target's addresses. Same reconcile model, manager and tunnel as
// adoptHostShells -- a jailed shell is another stream on the same socket home
// -- and the same OWN-switch gate: a Ghost its operator turned host shells off
// on opens none, whatever a server asks. The leash itself travels in each
// spec; the manager builds the cage before it spawns the PTY.
func (a *Agent) adoptJailShells(ctx context.Context, want []client.JailShell) {
	if !(a.cfg.HostShell && shell.HostShellSupported()) {
		return
	}
	specs := make([]shell.JailSpec, 0, len(want))
	for _, w := range want {
		specs = append(specs, shell.JailSpec{ID: w.ID, Cidrs: w.Cidrs,
			Host: w.Host, Hosts: w.Hosts})
	}
	a.mu.Lock()
	m := a.shells
	a.mu.Unlock()
	if m == nil {
		if len(specs) == 0 {
			return
		}
		m = shell.NewManager(func(dctx context.Context) (shell.Transport, error) {
			return socksrelay.DialPath(dctx, a.cfg.Server,
				socksrelay.ShellPath, a.id, a.cfg.Insecure)
		})
		a.mu.Lock()
		a.shells = m
		a.mu.Unlock()
	}
	m.ReconcileJailShells(ctx, specs)
}

// listenerReport is what to tell Oddjob about its listeners, or nil
// when this Ghost holds none. Nil and not an empty slice: the field
// is omitempty, and an omission means "no report" rather than "all
// of them failed".
func (a *Agent) listenerReport() []shell.Status {
	a.mu.Lock()
	m := a.shells
	a.mu.Unlock()
	if m == nil {
		return nil
	}
	return m.Report()
}

// reclaimLogger puts our writer back when a library has taken the
// process-wide logger away from us.
//
// katana runs IN PROCESS, and `types.NewCrawlerOptions` reaches
// `logutil.DisableDefaultLogger()`, which is
//
//	log.SetFlags(0); log.SetOutput(io.Discard)
//
// on the standard logger this whole agent writes to. So the first
// katana task of a ghost's life silently sent every subsequent log
// line to io.Discard -- the agent's own local logging, and with it
// anything the debug buffer would ever have had to send.
//
// It is exactly what it looks like in the fleet: on both ghosts that
// were not shipping, the last line in the container log is the one
// announcing a katana task, minutes or hours before they went on
// quietly claiming work. It also means no ghost running katana has
// had working local logs since katana was added, which is its own
// reason to fix this and not only the debug feature's.
//
// Checked rather than set unconditionally so that the theft can be
// reported once per occurrence instead of every beat, and so this
// costs a pointer comparison on the ordinary path. Called from the
// heartbeat, so recovery is one beat -- no library can take the log
// for longer than that, whichever library it turns out to be next.
func (a *Agent) reclaimLogger() {
	if a.logw == nil || log.Writer() == a.logw {
		return
	}
	log.SetOutput(a.logw)
	log.SetFlags(log.Ltime) // DisableDefaultLogger clears these too
	log.Printf("logging: the process logger had been redirected by a " +
		"scanner library; taken back")
}

// adoptDebug turns the agent's own log collection on or off to match
// Oddjob, and ships whatever has accumulated.
//
// Driven from the heartbeat response rather than from a command,
// because the heartbeat is the one thing a ghost does reliably even
// when everything else about it is wrong -- which is exactly the
// state this is for.
func (a *Agent) adoptDebug(ctx context.Context, on bool) {
	if a.dbg == nil {
		return
	}
	was := a.dbg.Enabled()
	if was != on {
		// Said out loud, and said BEFORE the switch when turning off,
		// so the line that explains why the log stops is the last
		// line in the log rather than the first one discarded.
		if on {
			a.dbg.SetEnabled(true)
			// Added to the buffer directly as well as logged. The
			// log line is for somebody on the host; this one is the
			// operator's proof the switch did something, and it has
			// to survive whatever is wrong with this host's logging
			// -- which is the usual reason for switching debug on.
			// Without it, "nothing has arrived" cannot be told from
			// "nothing has happened".
			a.dbg.Add("debug: logging to Oddjob is on; " +
				"this agent will send its log from here")
			log.Printf("debug: logging to Oddjob is on")
			return
		}
		log.Printf("debug: logging to Oddjob is off")
		a.dbg.SetEnabled(false)
		return
	}
	if !on {
		return
	}
	lines, lost := a.dbg.Drain()
	if lost > 0 {
		// Reported in the batch itself rather than only locally: an
		// operator reading the log in Oddjob needs to know it has a
		// hole in it, and that is not visible from the lines that
		// did arrive.
		lines = append(lines, debuglog.Line{
			At: time.Now().UTC(),
			Line: fmt.Sprintf("debug: %d earlier line(s) dropped, "+
				"this agent logged faster than it could send", lost),
		})
	}
	if len(lines) == 0 {
		return
	}
	out := make([]client.DebugLine, 0, len(lines))
	for _, l := range lines {
		out = append(out, client.DebugLine{At: l.At, Line: l.Line})
	}
	// A failed send is dropped, not retried. These are diagnostics
	// from a host that is usually already in trouble, and a growing
	// retry queue would be a second way for it to run out of memory.
	// Not logged on failure either: the send happens on every beat,
	// and a line about a failed send would itself be collected and
	// resent, which is a loop that fills the buffer with itself.
	_ = a.cli.ShipDebug(ctx, out)
}

// adoptServerParallel takes the number Oddjob sends on each heartbeat.
//
// **A local `--parallel` wins.** The precedence is deliberate and is
// not "most recent" or "most specific": the flag is set by whoever
// deployed the agent onto that machine, and it is the only way to say
// "this box must not be pushed harder than this" in a way a remote
// operator cannot undo. A server-side number is the live control for
// an engagement; a host-level limit is a property of somebody's
// hardware. Letting the first override the second would mean a
// compromised or merely mistaken server could drive a machine into
// swap, so it does not.
//
// Everything else: the server's number replaces what `capacity`
// measured, for the same reason `--parallel` does -- an operator who
// sets 8 and sees 2 with no explanation concludes the control does
// nothing. `retune` will keep measuring the host underneath, and the
// reason records that this is not the host's own answer.
//
// Zero means the server has no opinion, which is also what an older
// server sends by not sending the field at all. Neither is "run
// nothing", and reading it that way would idle the fleet against any
// server that had not been upgraded yet.
// clampCapacity decides how many tasks to run, given what Oddjob asked
// for and what the host was last measured able to stand.
//
// Oddjob's number wins, downwards. The engagement operator knows things
// the agent cannot -- how much of the client's network will tolerate
// being scanned at once, what else is pointed at the same estate -- and
// a server asking for less than the host could manage is an instruction,
// not a mistake to correct.
//
// What it cannot do is raise the number past what the memory will take.
// That is not a second opinion about appetite, it is the host saying it
// will fall over, and it has twice: a Ghost on a 5GB WSL2 VM ran six
// tasks down to 101MB free until the VM stopped answering, and a 1GB
// droplet asked for six against its own answer of three until it could
// no longer fork sshd. Both were set from Oddjob, and in both cases the
// agent had measured correctly and been overruled.
//
// `capacity.go` says the retune loop is what makes its deliberately low
// per-task estimate safe -- "a ghost that starts an amass watches its
// own headroom fall and stops taking new work". That was true only
// while nobody had set a number from the server, because doing so used
// to switch the loop off entirely. This is what reconnects them.
//
// want <= 0 is "no opinion", which is also what a server too old to
// send the field looks like. measured <= 0 is "not assessed yet".
func clampCapacity(want, measured int, measuredWhy string) (int, string) {
	switch {
	case want <= 0:
		return measured, measuredWhy
	case measured <= 0:
		return want, fmt.Sprintf("set to %d from Oddjob", want)
	case want <= measured:
		return want, fmt.Sprintf("set to %d from Oddjob", want)
	default:
		// The interesting case, and the one that must be loud: the
		// operator is not getting what they asked for, and an operator
		// who cannot see that just sees an agent running slowly.
		return measured, fmt.Sprintf(
			"%d from Oddjob, held to %d by this host: %s",
			want, measured, measuredWhy)
	}
}

// applyCapacity recomputes cap_ from the two inputs and logs a change.
// a.mu must NOT be held.
func (a *Agent) applyCapacity() {
	a.mu.Lock()
	eff, why := clampCapacity(a.capServerWant, a.capMeasured, a.capMeasuredWhy)
	changed := a.cap_ != eff
	a.cap_, a.capWhy = eff, why
	a.mu.Unlock()
	// A scanner sizing itself has to know how many of it may run at
	// once, because they share one host. Set from the EFFECTIVE
	// figure, so an operator raising the parallelism also makes each
	// run gentler rather than multiplying the load by their number.
	tasks.Parallelism = func() int { return eff }
	if changed {
		log.Printf("capacity now %d (%s)", eff, why)
	}
}

func (a *Agent) adoptServerParallel(n int) {
	if n <= 0 || a.cfg.Parallel > 0 {
		return
	}
	a.mu.Lock()
	a.capServerWant, a.capFromServer = n, true
	a.mu.Unlock()
	a.applyCapacity()
}

// retune re-measures the host and adopts the new number.
//
// Called periodically rather than once at startup: an agent shares its
// machine with whatever else runs there, and a capacity decided while
// the box was idle is wrong by the time somebody starts a build on it.
// The masscan probe is NOT repeated — it puts packets on the wire, and
// doing that every minute to re-learn a number that does not change is
// not a trade worth making. Cores and memory are free to read.
func (a *Agent) retune(ctx context.Context) {
	// This used to return early whenever Oddjob had set a number, on
	// the grounds that the two would otherwise fight on a sixty-second
	// cycle -- Oddjob says 8, the retune measures the box and says 2,
	// the next heartbeat says 8 again, and the fleet table flickers.
	//
	// That flicker was real, but it was caused by the two paths
	// DISAGREEING: one wrote the server's number and the other wrote
	// the measurement. Both now go through clampCapacity and compute
	// the same answer from the same two inputs, so there is nothing
	// left to flicker between -- and switching the measurement off was
	// what let a server number drive two hosts into the ground.
	as := capacity.Measure(ctx, false, a.cfg.Parallel)
	a.mu.Lock()
	a.capMeasured, a.capMeasuredWhy = as.Parallel, as.Reason
	a.mu.Unlock()
	a.applyCapacity()
}

func (a *Agent) registerWithRetry(ctx context.Context) error {
	delay := 2 * time.Second
	for {
		err := a.Register(ctx)
		if err == nil {
			return nil
		}
		log.Printf("register: %v (retrying in %s)", err, delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < 2*time.Minute {
			delay *= 2
		}
	}
}

// execute runs one task to completion. Several may be in flight at
// once, so it does NOT touch `busy`, `current` or `running`: the loop
// that started it owns those. It used to set them itself, which was
// correct while exactly one task could exist and became a bug the
// moment two could — whichever finished first cleared `busy` while the
// other was still going, and the server was told there was a free slot
// that did not exist.
//
// Two contexts, and the split is the point: `run` is the task's own,
// which Oddjob's cancel ends, and only the runner sees it. Everything
// said to the server -- "started", and above all the result -- goes on
// `ctx`, the agent's. Reporting on the task's context meant a cancelled
// task's `cancelled` result was itself cancelled on the way out, and sat
// in the spool until the next drain.
func (a *Agent) execute(ctx, run context.Context, t *client.Task) {
	log.Printf("task %d: %s", t.ID, t.Kind)
	if a.sp != nil {
		if err := a.sp.Begin(t.ID, t.Kind); err != nil {
			log.Printf("task %d: spool: %v", t.ID, err)
		}
	}
	// Checked before StartTask: nothing is going to run, and marking
	// it running first only put a start time on work that never began.
	//
	// The wording is matched by the server (NO_RUNNER_MARK in
	// backend/app/routers/agents.py): it requeues the task without
	// spending an attempt and stops offering this agent the kind. A
	// build that sends RunnerKinds is never offered one in the first
	// place; this is the path for a server catalogue that is newer
	// than what this agent registered with, and for older servers.
	runner, ok := tasks.Runners[t.Kind]
	if !ok {
		a.report(ctx, t.ID, client.Result{Status: "failed", ExitCode: -1,
			Error: "this agent has no runner for kind " + t.Kind +
				" — it may be older than the server"})
		return
	}
	if err := a.cli.StartTask(ctx, t.ID); err != nil {
		log.Printf("task %d: could not mark running: %v", t.ID, err)
	}

	// In flight for the child-process memory budget until it returns.
	defer capacity.Track(t.Kind)()

	start := time.Now()
	// How much of this host the run costs. Measured around the task by
	// sampling its own process tree, so the figure is the tool's and not
	// the whole agent's. Best-effort: a platform it cannot read reports
	// nothing rather than failing the result over a missing measurement.
	samp := resourceSampler{}
	if err := samp.begin(); err != nil {
		samp = resourceSampler{} // no baseline; Stop will report nothing
	}
	// Recovered rather than allowed to crash: one malformed task must
	// not take down an agent that is the only way onto that network.
	res := func() (r tasks.Result) {
		defer func() {
			if p := recover(); p != nil {
				r = tasks.Result{Status: "failed", ExitCode: -1,
					Error: "panic in runner: " + toString(p)}
			}
		}()
		// Through tasks.Run, not the runner directly: a task that
		// asked for an out-of-band callback needs a port bound and
		// proved reachable BEFORE its payload goes anywhere, and
		// kept open after the tool exits. See tasks/callback.go.
		// The task's own id, stamped AFTER decoding the server's
		// arguments so a task cannot name a different one by putting
		// the key in its own args. A runner needs it to ask the
		// server about the task it is running -- see TaskSecret.
		targs := tasks.Decode(t.Args)
		targs[tasks.TaskIDKey] = t.ID
		return tasks.RunKind(run, t.Kind, runner, targs, a.cfg.WorkDir)
	}()

	log.Printf("task %d: %s in %s — %s", t.ID, res.Status,
		time.Since(start).Round(time.Second), res.Summary+res.Error)

	// The run's cost, measured around it. Stopped here, after the tool
	// has exited, so its final CPU and memory are included; nil when the
	// platform could not measure it, which the server treats as "unknown".
	resource := samp.stop()

	// On disk before it goes on the wire. From here the result is
	// owed to the server and will be re-sent until acknowledged,
	// including across a restart.
	if a.sp != nil {
		if err := a.sp.Finish(t.ID, res.Status, res.Output, res.Stderr,
			res.Summary, res.ExitCode, res.Error, resource); err != nil {
			log.Printf("task %d: spool: %v", t.ID, err)
		}
		if err := a.sp.NoteKill(t.ID, res.KilledSignal, res.OOM); err != nil {
			log.Printf("task %d: spool: %v", t.ID, err)
		}
	}

	a.report(ctx, t.ID, client.Result{
		Status: res.Status, Output: res.Output, Stderr: res.Stderr,
		Summary: res.Summary, ExitCode: res.ExitCode, Error: res.Error,
		Resource: resource, KilledSignal: res.KilledSignal, OOM: res.OOM,
	})

	// Per-task cleanup: remove any temp files this task left behind.
	// The runners normally defer os.Remove on their own output files,
	// but a crash or context cancel between CreateTemp and the deferred
	// Remove leaves orphans. Sweep the workdir for the known patterns
	// that are NOT constant-name (gobuster wordlists) and NOT in spool/.
	a.cleanupTask()
}

// cleanupTask removes orphaned scanner output from the workdir.
//
// Tasks run in parallel in this one directory, so it skips every path a
// running task still holds (tasks.InUse). Sweeping by name alone deleted
// the output of every scan still in flight whenever any task finished.
//
// The runners create temp files like "nmap-1234567890.xml" via
// os.CreateTemp and delete them on return. If a runner panics or is
// killed before its deferred Remove runs, the file persists. This
// sweeps everything matching the known tool-output patterns that is
// not one of the constant-name files (gobuster wordlists) and not in
// the spool/ subdirectory.
func (a *Agent) cleanupTask() {
	dir := a.cfg.WorkDir
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	// Constant-name files that are reused across tasks and must survive.
	keep := map[string]bool{
		"gobuster-builtin.txt":  true,
		"gobuster-wordlist.txt": true,
		"identity.json":         true,
	}
	for _, e := range entries {
		name := e.Name()
		if keep[name] || tasks.InUse(filepath.Join(dir, name)) {
			continue
		}
		if e.IsDir() && name != "spool" {
			// Remove orphaned task directories (e.g. poc-*).
			// katana-chrome-* is a headless crawl's browser profile.
			if strings.HasPrefix(name, "poc-") || strings.HasPrefix(name, "katana-chrome-") {
				_ = os.RemoveAll(filepath.Join(dir, name))
			}
			continue
		}
		// Tool output temp files: <kind>-<random>.<ext>
		for _, prefix := range []string{"nmap-", "masscan-", "nuclei-", "httpx-", "katana-", "amass-"} {
			if strings.HasPrefix(name, prefix) && !strings.HasSuffix(name, ".txt") {
				_ = os.Remove(filepath.Join(dir, name))
				break
			}
		}
	}
}

// janitor periodically sweeps the workdir of orphaned files older than
// an hour. This catches orphans from tasks that were running when the
// agent was killed (SIGKILL) and whose deferred cleanup never ran.
func (a *Agent) janitor(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			dir := a.cfg.WorkDir
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			cutoff := time.Now().Add(-1 * time.Hour)
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() && name == "spool" {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				if info.ModTime().After(cutoff) {
					continue
				}
				// Constant-name files survive the janitor too. `dit`
				// holds katana's page classifier model: fetched once
				// per host, and deleting it hourly would mean fetching
				// it again from a third party every hour.
				switch name {
				case "gobuster-builtin.txt", "gobuster-wordlist.txt", "identity.json", "dit":
					continue
				}
				p := filepath.Join(dir, name)
				// Age is not ownership: a full-port nmap of one host
				// can go well past an hour without touching its -oX
				// file, and its task timeout is two.
				if tasks.InUse(p) {
					continue
				}
				if e.IsDir() {
					_ = os.RemoveAll(p)
				} else {
					_ = os.Remove(p)
				}
			}
		}
	}
}

// undeliverable reports whether the server will NEVER accept this
// result, as opposed to not having accepted it yet.
//
// The distinction is narrow on purpose, and the reason is recent: for
// about an hour this agent's routes did not match the server's, and
// every single call came back 404. An agent that treated "404" as
// "give up" would have discarded real scan output from a client's
// estate because of a deployment mistake.
//
// So the code alone is not enough. It has to be a 404 whose body says
// the SERVER looked for this task and does not have it — which is a
// fact about the task, not about the route. A 404 from a path that
// does not exist says something quite different and is retried.
//
// Matching on a message is brittle, and the brittleness is in the
// safe direction: if the wording changes, this stops recognising
// anything and the old retry-forever behaviour comes back. That is a
// bug to notice, not data to lose.
func undeliverable(err error) (string, bool) {
	var he *client.HTTPError
	if !errors.As(err, &he) || he.Code != http.StatusNotFound {
		return "", false
	}
	if strings.Contains(strings.ToLower(he.Body), "no such task") {
		return he.Body, true
	}
	return "", false
}

func (a *Agent) report(ctx context.Context, id int, r client.Result) {
	if err := a.cli.SubmitResult(ctx, id, r); err != nil {
		if a.sp != nil {
			if why, dead := undeliverable(err); dead {
				// Kept on disk, not deleted: the scan ran, and the
				// output is the only record that it did.
				if derr := a.sp.Dropped(id, why); derr != nil {
					log.Printf("task %d: spool: %v", id, derr)
				}
				log.Printf("task %d: the server does not know this task (%v) "+
					"— it will NOT be retried. The result is kept in the "+
					"spool; %d undeliverable result(s) are now held there",
					id, err, a.sp.DeadCount())
				return
			}
			a.sp.Attempted(id)
			// Not lost any more: it is on disk and the next drain will
			// try again. Worth saying at all because a result that is
			// hours late is still a surprise to whoever is watching.
			log.Printf("task %d: not delivered (%v) — held in the spool "+
				"and will be retried", id, err)
			return
		}
		log.Printf("task %d: RESULT LOST: %v", id, err)
		return
	}
	if a.sp != nil {
		if err := a.sp.Delivered(id); err != nil {
			log.Printf("task %d: spool: %v", id, err)
		}
	}
}

// drain re-sends anything the spool still owes the server, and closes
// out work that was interrupted.
//
// Run at startup and on every heartbeat. The startup case is the one
// that matters: it is how a result that finished moments before a
// reboot still reaches the engagement.
func (a *Agent) drain(ctx context.Context) {
	if a.sp == nil {
		return
	}

	// Tasks that were mid-flight when the process stopped. The tool is
	// gone with it, so they cannot be finished -- but the server is
	// still waiting, and a task stuck in `running` forever is worse
	// than a task that says plainly it was interrupted.
	//
	// Anything THIS process is running right now is not an orphan.
	// drain runs on every heartbeat, and tasks now execute
	// concurrently rather than blocking the loop, so a scan that takes
	// longer than one heartbeat interval is still open in the spool
	// when drain next looks at it. Without this check every such task
	// was reported interrupted eight seconds after it started, while
	// it was still running — and then retried, and reported again.
	a.mu.Lock()
	live := make(map[int]bool, len(a.running))
	for id := range a.running {
		live[id] = true
	}
	a.mu.Unlock()

	a.mu.Lock()
	exit := a.lastExit
	a.mu.Unlock()
	orphans, _ := a.sp.Orphaned()
	for _, e := range orphans {
		if live[e.TaskID] {
			continue
		}
		log.Printf("task %d: was running when this agent stopped — "+
			"reporting it as interrupted", e.TaskID)
		// The opening words are what the server matches on
		// (INTERRUPTED_MARK in routers/agents.py) to requeue the
		// task WITHOUT spending one of its attempts: the agent
		// dying is not evidence against a task that merely shared
		// the process with whatever killed it. Do not reword them.
		msg := interruptedMark + "; it did not complete and produced no output"
		if exit != "" {
			msg += " (" + exit + ")"
		}
		_ = a.sp.Finish(e.TaskID, "failed", "", "", "", -1, msg, nil)
	}

	pending, _ := a.sp.Pending()
	for _, e := range pending {
		if ctx.Err() != nil {
			return
		}
		log.Printf("task %d: delivering a result held since %s (attempt %d)",
			e.TaskID, e.EndedAt, e.Attempts+1)
		a.report(ctx, e.TaskID, client.Result{
			Status: e.Status, Output: e.Output, Stderr: e.Stderr,
			Summary: e.Summary, ExitCode: e.ExitCode, Error: e.Error,
			Resource: e.Resource, KilledSignal: e.KilledSignal, OOM: e.OOM,
		})
	}
}

func (a *Agent) lastExitNote() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastExit
}

// owed is how many results are waiting to be delivered, for the
// call-in API. An operator asking "is this agent stuck?" wants this
// number, not a boolean.
func (a *Agent) owed() int {
	if a.sp == nil {
		return 0
	}
	_, pending := a.sp.Count()
	return pending
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if e, ok := v.(error); ok {
		return e.Error()
	}
	return "unknown"
}

// tooLongSilent reports how long Oddjob has been unreachable, and
// whether that is past the limit.
//
// The clock starts at the last SUCCESSFUL contact on disk. If there
// has never been one — a Ghost that enrolled and immediately lost the
// server — the process start is used instead, so a host that was never
// reachable still cleans itself up rather than sitting there forever.
func (a *Agent) tooLongSilent() (time.Duration, bool) {
	if a.cfg.MaxSilence <= 0 {
		return 0, false
	}
	since := retire.LastContact(a.cfg.WorkDir)
	if since.IsZero() {
		since = a.started
	}
	d := time.Since(since)
	return d, d > a.cfg.MaxSilence
}

// retire takes this Ghost off the host for good.
//
// Order matters, and it is: deliver, then tell, then uninstall, then
// mark.
//
//   - deliver first, because a result still in the spool is the last
//     useful thing this Ghost will ever do and nothing below can be
//     undone afterwards;
//   - tell the server before uninstalling, while the tools are still
//     there to be named, and because the report is best-effort — on
//     the dead-man path the server is unreachable by definition;
//   - uninstall only what the ledger says we installed;
//   - mark last, so a crash anywhere above leaves a Ghost that will
//     try again rather than one that is silently half-retired.
//
// `reachable` says whether the server is believed to be listening. It
// is false on the dead-man path, where skipping the report saves a
// pointless timeout on a host that is already stranded.
func (a *Agent) retire(ctx context.Context, reason string, reachable bool) {
	log.Printf("retiring: %s", reason)

	// Deliver whatever is owed. Bounded: a stranded Ghost must not
	// spend an hour retrying a server that is not there.
	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	a.drain(dctx)
	cancel()

	entries, lerr := retire.Ledger(a.cfg.WorkDir)
	if lerr != nil {
		log.Printf("WARNING: %v — tools this ghost installed may be left "+
			"behind on this host", lerr)
	}

	// Uninstall exactly what we put here. Given its own context: the
	// caller's may already be cancelled by the signal that is stopping
	// us, and a cancelled context would skip the cleanup entirely.
	rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Minute)
	removals := tools.Remove(rctx, toInstallReports(entries), tools.Privileged())
	rcancel()

	var removed, kept, failed []string
	for _, r := range removals {
		switch r.Action {
		case "removed":
			removed = append(removed, r.Tool)
			log.Printf("  removed %s (%s)", r.Tool, r.Via)
		case "kept":
			kept = append(kept, r.Tool)
		default:
			failed = append(failed, r.Tool+": "+r.Detail)
			log.Printf("  could NOT remove %s: %s", r.Tool, r.Detail)
		}
	}
	if len(entries) == 0 {
		log.Printf("  nothing to uninstall: this ghost installed no tools here")
	}

	reported := false
	if reachable {
		rep, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
		if err := a.cli.Retired(rep, reason, removed, kept, failed); err != nil {
			log.Printf("  could not tell Oddjob it has retired: %v", err)
		} else {
			reported = true
		}
		cancel2()
	}

	// The tombstone goes last and is what makes this stick. Exiting is
	// not enough: `--restart unless-stopped` and `Restart=always` both
	// bring a Ghost back within seconds, and both are what the
	// documentation tells people to use.
	if err := retire.Mark(a.cfg.WorkDir, retire.Tombstone{
		Reason: reason, Removed: removed, Kept: kept, Failed: failed,
		Reported: reported,
	}); err != nil {
		log.Printf("WARNING: could not write the retirement marker (%v) — "+
			"a supervisor WILL restart this ghost", err)
		return
	}
	log.Printf("retired. This ghost will not start again from %s until the "+
		"marker is removed.", a.cfg.WorkDir)
}

func toInstallReports(in []retire.Entry) []tools.InstallReport {
	out := make([]tools.InstallReport, 0, len(in))
	for _, e := range in {
		out = append(out, tools.InstallReport{
			Tool: e.Tool, Action: e.Action, Version: e.Version,
			Via: e.Via, Pkg: e.Pkg, Path: e.Path})
	}
	return out
}

// capabilities is what this agent reports it has: the installed tools, and
// whether it can cage a proof script nobody has read.
func capabilities(ctx context.Context) map[string]string {
	out := tools.Installed(ctx)
	if v, ok := tasks.Sandbox(ctx); ok {
		out[tasks.SandboxCapability] = v
	}
	return out
}
