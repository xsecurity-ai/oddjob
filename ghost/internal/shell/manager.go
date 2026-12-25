package shell

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"

	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// Spec is one listener Oddjob has asked this Ghost to hold.
type Spec struct {
	ID       int    `json:"id"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

func (s Spec) key() string { return fmt.Sprintf("%s/%d", s.Protocol, s.Port) }

// Status is what became of one. Sent back on the next heartbeat.
//
// `Bound` is a fact about this host, not an opinion: it is true only
// when the socket is actually held. The operator's screen says
// "pending" until one of these arrives, which is the honest state --
// see `app/listeners.report`, which refuses to read silence as
// failure.
type Status struct {
	ID    int    `json:"id"`
	Bound bool   `json:"bound"`
	Error string `json:"error,omitempty"`
}

// closer is the half of a listener the manager needs.
type closer interface {
	Close() error
}

type held struct {
	spec Spec
	stop context.CancelFunc
	ln   closer
}

// Manager keeps this Ghost's listeners matching what Oddjob asked
// for.
//
// Reconciliation, not commands: the heartbeat carries the whole
// desired set every time and this works out the difference. A
// command stream would need the agent to have received every message
// ever sent -- and an agent that was offline for an hour has not,
// so its ports would be whatever the last message it did get said.
//
// The tunnel is opened when the first listener is wanted and closed
// when the last goes, because a websocket held open for nothing is a
// connection an operator has to explain in a netstat.
type Manager struct {
	// dial opens a fresh tunnel home. Called again after a drop.
	dial func(context.Context) (Transport, error)

	mu     sync.Mutex
	mux    *Mux
	closer func()
	held   map[string]*held
	status map[int]Status
	// hostShells maps a server session id to the stream a login-shell
	// PTY was opened on. Separate from `held`, which is listeners: a
	// host shell holds no port, only a PTY and a stream, and keeping
	// them apart is what lets the idle check below keep the tunnel up
	// for a shell with no listener behind it.
	hostShells map[int]uint32
	// browsers maps a RECORDING's job id (the server's) to the browser
	// driving it. Separate from `held` and `hostShells` for the reason
	// the others are apart: a recording binds no port and holds no PTY,
	// and nothing that reconciles listeners should ever end one.
	browsers map[int]*liveBrowser
	// Attempted job IDs are retained for this Ghost process, so a relay or
	// heartbeat gap cannot repeat the initial application request.
	browserAttempts map[int]struct{}
}

func NewManager(dial func(context.Context) (Transport, error)) *Manager {
	return &Manager{dial: dial, held: map[string]*held{},
		status: map[int]Status{}, hostShells: map[int]uint32{},
		browsers: map[int]*liveBrowser{}, browserAttempts: map[int]struct{}{}}
}

// Report is what to tell Oddjob on the next beat.
//
// Only listeners this agent has actually tried are in it. A spec it
// has never seen is absent rather than reported as failed, because
// "I have not got to it" and "it would not bind" are different
// answers and only one of them needs an operator.
func (m *Manager) Report() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.status))
	for _, s := range m.status {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Reconcile makes the held set match `want`.
//
// Ports already held with the same id are left ALONE. Rebinding one
// on every beat would drop every shell on it every few seconds,
// which is the one thing this feature exists to prevent.
func (m *Manager) Reconcile(ctx context.Context, want []Spec) {
	wanted := map[string]Spec{}
	for _, s := range want {
		if s.Protocol == "" {
			s.Protocol = "tcp"
		}
		if s.Port <= 0 || s.Port > 65535 {
			// The server validates this too. Checked again here
			// because a Ghost binding whatever a server told it to
			// is a Ghost that does what a compromised server says.
			continue
		}
		wanted[s.key()] = s
	}

	m.mu.Lock()
	var drop []*held
	for key, h := range m.held {
		if w, ok := wanted[key]; !ok || w.ID != h.spec.ID {
			drop = append(drop, h)
			delete(m.held, key)
			delete(m.status, h.spec.ID)
		}
	}
	m.mu.Unlock()

	for _, h := range drop {
		log.Printf("shell: releasing %s", h.spec.key())
		h.stop()
		_ = h.ln.Close()
	}

	for key, spec := range wanted {
		m.mu.Lock()
		_, already := m.held[key]
		m.mu.Unlock()
		if already {
			continue
		}
		m.open(ctx, spec)
	}

	m.mu.Lock()
	// The tunnel is torn down only when there is NOTHING left on it --
	// no listener AND no live stream. `mux.live()` counts every sink,
	// which includes the host-shell PTYs: a terminal the operator
	// opened keeps the tunnel up even though it holds no port, and
	// closing the mux from under it would drop their shell. Without the
	// `live()` check this closed the one thing a host shell needs the
	// instant the last listener went.
	idle := len(m.held) == 0 && len(m.browsers) == 0 &&
		m.mux != nil && m.mux.live() == 0
	stop := m.closer
	m.mu.Unlock()
	if idle && stop != nil {
		stop()
	}
}

// open binds one listener and records what happened either way.
func (m *Manager) open(ctx context.Context, spec Spec) {
	mux, err := m.tunnel(ctx)
	if err != nil {
		// No route home, so a bound port would catch shells nobody
		// can see. Recorded as a failure WITH the reason -- an
		// operator reading "tunnel: 401" looks at the agent's keys
		// rather than at the client's firewall.
		m.note(spec.ID, false, fmt.Sprintf("no tunnel to oddjob: %v", err))
		return
	}

	// Its own context, so releasing one listener does not stop the
	// others. Cancelling it ends this listener's accept loop.
	lctx, cancel := context.WithCancel(ctx)
	var ln closer
	switch spec.Protocol {
	case "udp":
		p, perr := OpenPacket(lctx, mux, spec.Port)
		if perr != nil {
			cancel()
			m.note(spec.ID, false, perr.Error())
			return
		}
		ln = p
		go func() {
			if err := p.Run(lctx); err != nil && lctx.Err() == nil {
				log.Printf("shell: udp/%d stopped: %v", spec.Port, err)
			}
		}()
	default:
		l, lerr := Open(lctx, mux, spec.Port)
		if lerr != nil {
			cancel()
			// The message people actually need: "address already in
			// use" is the whole answer most of the time.
			m.note(spec.ID, false, lerr.Error())
			return
		}
		ln = l
		go func() {
			if err := l.Run(lctx); err != nil && lctx.Err() == nil {
				log.Printf("shell: tcp/%d stopped: %v", spec.Port, err)
			}
		}()
	}

	m.mu.Lock()
	m.held[spec.key()] = &held{spec: spec, stop: cancel, ln: ln}
	m.mu.Unlock()
	m.note(spec.ID, true, "")
	log.Printf("shell: holding %s", spec.key())
}

// hostShellProc is a login-shell PTY the manager relays bytes to and
// from. The real one (hostshell_unix.go) wraps a creack/pty master; a
// Windows build has none. It is an interface, and spawnHostShell a var,
// so the open/pump logic here is exercised in a test with a fake pair
// of pipes rather than a real terminal.
type hostShellProc interface {
	sink
	read(b []byte) (int, error)
	resize(rows, cols uint16) error
}

// ReconcileHostShells opens the interactive shells the operator has
// asked for, by session id.
//
// Reconcile, not command, exactly like the listeners: `want` is the
// whole desired set every beat, so a Ghost that missed one is right on
// the next. But it only ever OPENS -- a shell absent from `want` is NOT
// closed here. Once the server sees a shell open it drops the id from
// the pending set it sends, so the id leaving `want` is the normal case
// for a running terminal; closing on absence would kill it the instant
// it worked. A host shell ends only when the operator closes it (a
// CLOSE down the tunnel) or its PTY exits.
func (m *Manager) ReconcileHostShells(ctx context.Context, want []int) {
	for _, sid := range want {
		m.mu.Lock()
		_, running := m.hostShells[sid]
		m.mu.Unlock()
		if running {
			continue
		}
		m.openHostShell(ctx, sid)
	}
}

// JailSpec is one jailed terminal to open: a host shell confined to Cidrs.
// Hosts are the target's DNS names, each resolved (its addresses join the
// cage) and mapped inside the jail so an operator can use any of them; Host
// is the primary name, a fallback when Hosts is empty. Enforcement is on the
// addresses.
type JailSpec struct {
	ID    int
	Cidrs []string
	Host  string
	Hosts []string
}

// ReconcileJailShells opens the jailed terminals the operator has asked for.
// Same reconcile-not-command model as ReconcileHostShells; a jail is tracked
// in the same map (session ids are globally unique), and spawning differs only
// in that the Ghost builds the egress cage before the PTY and tears it down
// when the shell ends.
func (m *Manager) ReconcileJailShells(ctx context.Context, want []JailSpec) {
	for _, spec := range want {
		m.mu.Lock()
		_, running := m.hostShells[spec.ID]
		m.mu.Unlock()
		if running {
			continue
		}
		m.openJailShell(ctx, spec)
	}
}

// openHostShell spawns a plain login-shell PTY for one pending session.
func (m *Manager) openHostShell(ctx context.Context, sid int) {
	m.openShellWith(ctx, sid, spawnHostShell)
}

// openJailShell spawns a login-shell PTY confined to the spec's addresses.
func (m *Manager) openJailShell(ctx context.Context, spec JailSpec) {
	m.openShellWith(ctx, spec.ID, func() (hostShellProc, error) {
		return spawnJailedShell(spec)
	})
}

// openShellWith spawns a PTY for one pending session with the given spawn
// function and announces it on the stream it landed on. The host and jail
// paths differ only in that function: a jailed shell's proc builds an iptables
// cage before exec and removes it on close, which is otherwise invisible here.
func (m *Manager) openShellWith(ctx context.Context, sid int,
	spawn func() (hostShellProc, error)) {
	mux, err := m.tunnel(ctx)
	if err != nil {
		// No route home, so there is nothing to announce the shell on
		// and no point spawning one. The server's own timeout closes
		// the pending session, and the next beat retries -- it does not
		// need the tunnel to ask again. Logged, because a tunnel that
		// will not come up is the operator's to know about.
		log.Printf("shell: host shell %d: no tunnel home: %v", sid, err)
		return
	}
	hp, err := spawn()
	if err != nil {
		// The tunnel is up but the PTY would not start -- host shells
		// off on this build, or no shell on the box. SAY so, on stream
		// 0 (it binds nothing), so the server closes the pending session
		// with the reason instead of leaving the operator's terminal
		// waiting on a shell that is never coming.
		if sendErr := m.send(ctx, mux, socksrelay.HOSTSHELL, 0,
			socksrelay.HostShellPayload(sid, err.Error())); sendErr != nil {
			log.Printf("shell: host shell %d refused (%v); could not tell "+
				"the server: %v", sid, err, sendErr)
		}
		return
	}

	id := mux.add(hp)
	m.mu.Lock()
	m.hostShells[sid] = id
	m.mu.Unlock()
	// Announced BEFORE any bytes move, like a caught shell: a DATA frame
	// for a stream the server has not been told to bind has nowhere to
	// go. Empty reason = opened; the server binds this session to this
	// stream.
	if err := m.send(ctx, mux, socksrelay.HOSTSHELL, id,
		socksrelay.HostShellPayload(sid, "")); err != nil {
		log.Printf("shell: host shell %d: could not announce: %v", sid, err)
		mux.drop(ctx, id)
		m.mu.Lock()
		delete(m.hostShells, sid)
		m.mu.Unlock()
		return
	}
	log.Printf("shell: host shell %d open on stream %d", sid, id)
	go m.pumpHostShell(ctx, mux, id, sid, hp)
}

// pumpHostShell relays what the login shell prints home until it ends.
// Mirrors Listener.read: read a chunk, send DATA, drop on EOF -- the
// drop closes the sink (killing the PTY) and tells the server.
func (m *Manager) pumpHostShell(ctx context.Context, mux *Mux, id uint32,
	sid int, hp hostShellProc) {
	defer func() {
		mux.drop(ctx, id)
		m.mu.Lock()
		delete(m.hostShells, sid)
		m.mu.Unlock()
	}()
	buf := make([]byte, ReadChunk)
	for {
		n, err := hp.read(buf)
		if n > 0 {
			if sendErr := m.send(ctx, mux, socksrelay.DATA, id,
				buf[:n]); sendErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// send serialises one frame onto a mux. A thin wrapper so the host-shell
// paths use the mux's own write mutex rather than reaching past it --
// two goroutines writing a websocket interleave into something neither
// end can decode.
func (m *Manager) send(ctx context.Context, mux *Mux, kind byte,
	id uint32, payload []byte) error {
	return mux.send(ctx, kind, id, payload)
}

// tunnel returns the live mux, dialling one if there is none.
func (m *Manager) tunnel(ctx context.Context) (*Mux, error) {
	m.mu.Lock()
	if m.mux != nil {
		mux := m.mux
		m.mu.Unlock()
		return mux, nil
	}
	m.mu.Unlock()

	t, err := m.dial(ctx)
	if err != nil {
		return nil, err
	}
	mux := NewMux(t)
	tctx, cancel := context.WithCancel(ctx)

	m.mu.Lock()
	m.mux = mux
	m.closer = func() {
		cancel()
		mux.Close()
		m.mu.Lock()
		m.mux = nil
		m.closer = nil
		m.mu.Unlock()
	}
	stop := m.closer
	m.mu.Unlock()

	go func() {
		err := mux.Run(tctx)
		// Read BEFORE stop(), which cancels this very context --
		// asking afterwards always answers "deliberate" and the
		// release below never runs.
		deliberate := tctx.Err() != nil
		stop()
		if deliberate {
			return // this manager shutting down on purpose
		}
		// The tunnel went while listeners still want it.
		//
		// The listeners have to be RELEASED, not kept. Each one
		// holds a pointer to this mux, and the transport under it is
		// dead -- so a port left bound would go on accepting
		// callbacks and sending them into a closed socket, for ever.
		// Reconcile would not fix it either: it sees the port as
		// already held and leaves it alone, which is exactly right
		// when the tunnel is up and exactly wrong here.
		//
		// Nothing announces that failure. The port answers, the
		// payload connects, and no session ever appears in Oddjob.
		// So: drop them, and let the next beat rebind against a
		// fresh tunnel. The shells that were live are lost either
		// way -- the route to them is what went -- which is why the
		// server marks them `lost` rather than `closed`.
		log.Printf("shell: tunnel ended (%v); releasing listeners to rebind", err)
		m.releaseAll()
	}()
	return mux, nil
}

// releaseAll drops every listener and forgets what was reported
// about them, so the next Reconcile binds them again from scratch.
//
// Host-shell tracking is cleared too. When the tunnel dies the mux is
// closed, which closes every sink -- so the PTYs are already killed by
// the time this runs; forgetting the ids keeps a stale stream from
// blocking a re-open. The pump goroutines also delete their own id on
// the way out, which is harmless to repeat: a map delete of a missing
// key does nothing. The server marks these sessions `lost`, not
// pending, so it does not ask for them again.
func (m *Manager) releaseAll() {
	m.mu.Lock()
	all := make([]*held, 0, len(m.held))
	for key, h := range m.held {
		all = append(all, h)
		delete(m.held, key)
		delete(m.status, h.spec.ID)
	}
	m.hostShells = map[int]uint32{}
	m.mu.Unlock()
	for _, h := range all {
		h.stop()
		_ = h.ln.Close()
	}
}

func (m *Manager) note(id int, bound bool, why string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status[id] = Status{ID: id, Bound: bound, Error: why}
}

// Close releases every listener and the tunnel.
func (m *Manager) Close() {
	m.ReconcileBrowser(context.Background(), nil)
	m.releaseAll()
	m.mu.Lock()
	stop := m.closer
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
}
