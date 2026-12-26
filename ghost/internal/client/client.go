// Package client is the outbound half: a Ghost talking to Oddjob.
package client

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/blockwatch"
	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
	"github.com/xsecurity-ai/oddjob/ghost/internal/shell"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tasks"
)

type Client struct {
	base string
	key  string
	id   *identity.Identity
	http *http.Client
}

// UseIdentity switches this client from presenting a bearer key to
// signing each request. Once set, the key is not sent at all: the
// server refuses a key from an agent that has an identity, and sending
// both would only mean leaking the weaker secret onto the wire twice a
// minute for no benefit.
func (c *Client) UseIdentity(id *identity.Identity) { c.id = id }

func New(base, key string, insecure bool) *Client {
	// Cloned from the default so the agent inherits HTTP_PROXY, the
	// connection pool sizes and the timeouts Go tunes, rather than the
	// zero value's none-of-that.
	//
	// Comma-ok, not a bare assertion. http.DefaultTransport is a
	// package-level RoundTripper any imported library can replace with
	// a wrapper of its own; a bare assertion would then panic inside
	// New(), which runs before the agent has logged a single line, on a
	// host nobody is watching. Proxy support is the one default worth
	// carrying by hand into the fallback — a Ghost on an engagement
	// network frequently has no route out except the client's proxy.
	tr, ok := http.DefaultTransport.(*http.Transport)
	if ok {
		tr = tr.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	if insecure {
		// Opt-in, and never the default. Worth being precise about what
		// it does and does not give up: the body is sealed end-to-end
		// under a key only this agent and its Oddjob hold, and the
		// server is authenticated by a pinned Ed25519 identity, so
		// skipping certificate verification costs the transport's
		// opinion of who the peer is — not the agent's.
		//
		// MinVersion is set explicitly because replacing TLSClientConfig
		// discards whatever the cloned default transport had. Go's own
		// client default is already 1.2; writing it down means a future
		// edit to this struct cannot silently allow 1.0.
		tr.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 — opt-in, see config
			MinVersion:         tls.VersionTLS12,
		}
	}
	return &Client{
		base: strings.TrimRight(base, "/"),
		key:  key,
		// No global timeout: a result POST can carry tens of megabytes
		// of scan XML over a slow link, and cutting that off turns a
		// finished scan into a lost one. Per-call contexts bound the
		// short requests instead.
		http: &http.Client{Transport: tr},
	}
}

// IPv6 is what the agent proved about its own IPv6. OK is a pointer so
// that "not checked yet" is left out rather than sent as no.
type IPv6 struct {
	OK       *bool  `json:"ipv6_ok,omitempty"`
	Outbound string `json:"outbound_ipv6,omitempty"`
	Note     string `json:"ipv6_note,omitempty"`
}

// RegisterReq is what this agent tells the server about itself.
type RegisterReq struct {
	//: runtime.GOOS: what this binary is. Correct for choosing a
	//: binary or an install snippet, and the wrong answer to "which
	//: machine is the Windows one" — see HostPlatform.
	Platform   string            `json:"platform"`
	Arch       string            `json:"arch"`
	Version    string            `json:"version"`
	Hostname   string            `json:"hostname"`
	Privileged bool              `json:"privileged"`
	Tools      map[string]string `json:"tools"`
	//: Tools this host could not get, and why. The server uses it to
	//: stop sending work that needs them — a task that fails for a
	//: missing tool costs three dispatches and tells the operator
	//: nothing they can act on.
	MissingTools map[string]string `json:"missing_tools,omitempty"`
	//: The task kinds this build has a runner for (tasks.Kinds). The
	//: server skips any other kind when choosing work for this agent,
	//: so a kind newer than this binary waits in the pool for a newer
	//: ghost instead of being taken here and failed. Never omitted
	//: when empty: absent means "an older build that does not say",
	//: which the server reads as unknown.
	RunnerKinds []string `json:"runner_kinds"`
	CallInURL   string   `json:"call_in_url,omitempty"`
	//: What the agent sees of itself. The server only ever sees the
	//: last hop the connection came from, which behind NAT or a
	//: tunnel is not the agent at all.
	OutboundIP string `json:"outbound_ip,omitempty"`
	//: How OutboundIP was arrived at: an external service, the local
	//: routing table, or a container's private namespace. Sent because
	//: the three are not interchangeable and the number alone cannot
	//: be told apart — a container address used to arrive here looking
	//: exactly like an egress address.
	OutboundIPSource string `json:"outbound_ip_source,omitempty"`
	//: What qualifies it: which lookup failed, what the address is
	//: not. Prose, for a tooltip rather than a column.
	OutboundIPNote string `json:"outbound_ip_note,omitempty"`
	IPv6
	Interfaces []string `json:"interfaces,omitempty"`
	//: What `OutboundIP` is CALLED, asked of a public resolver
	//: (8.8.8.8) rather than the host's own. A Ghost in a VPC or
	//: behind split-horizon DNS gets an internal answer from its
	//: resolver, and the question is what the CLIENT sees.
	PublicName string `json:"public_name,omitempty"`
	//: Why there is no name, when there is none: no PTR, not a
	//: public address, or the resolver could not be reached. Three
	//: different facts, and the last is not the second.
	PublicNameNote string `json:"public_name_note,omitempty"`
	//: Whether this host can bind a port below 1024, and whether we
	//: were able to find out. A Ghost deployed without
	//: CAP_NET_BIND_SERVICE is uid 0, scans perfectly, and cannot
	//: hold 443 -- which is the port a callback most wants.
	CanBindPrivileged      bool   `json:"can_bind_privileged,omitempty"`
	CanBindPrivilegedKnown bool   `json:"can_bind_privileged_known,omitempty"`
	BindNote               string `json:"bind_note,omitempty"`
	//: The OS of the machine underneath, where that differs from
	//: Platform: a Linux container on WSL2 on Windows Server reports
	//: platform=linux, host_platform=windows. Empty when it could not
	//: be determined, which is deliberately distinct from "linux".
	HostPlatform string `json:"host_platform,omitempty"`
	//: The evidence for HostPlatform, so the claim can be checked.
	HostPlatformSource string `json:"host_platform_source,omitempty"`
	//: The container runtime this agent is inside, empty if none was
	//: detected. Absence of a marker is not proof of absence of a
	//: container.
	Container string `json:"container,omitempty"`
	//: A random id per process. The server counts restarts by it: a
	//: ghost OOM-killed every two minutes re-registers within seconds
	//: and otherwise just looks online.
	BootID string `json:"boot_id,omitempty"`
	//: How the previous process ended, "" if it ended cleanly. Prose,
	//: built from what that process left on disk -- see runstate.go.
	LastExit string `json:"last_exit,omitempty"`
}

type RegisterResp struct {
	OK          bool     `json:"ok"`
	AgentID     int      `json:"agent_id"`
	Project     string   `json:"project"`
	Installable []string `json:"installable"`
	TaskKinds   []string `json:"task_kinds"`
	Note        string   `json:"note"`
	// The decoy "Welcome to Oddjob" page the agent serves so a subdomain
	// takeover of its address can be proved. Sent on every register, so a
	// toggle or a port change the operator makes takes effect on the next
	// reconnect. WelcomePort 0 or WelcomeEnabled false means serve nothing.
	WelcomeEnabled bool `json:"welcome_enabled"`
	WelcomePort    int  `json:"welcome_port"`
}

type Task struct {
	ID   int             `json:"id"`
	Kind string          `json:"kind"`
	Args json.RawMessage `json:"args"`
}

// HTTPError is a reply the server refused with.
//
// A typed error rather than a formatted string because one caller has
// to make a decision on the code: a spooled result whose task the
// server has never heard of will never be accepted, and retrying it
// every heartbeat forever is the behaviour this replaces. Everything
// else just prints it, and it prints the same as before.
type HTTPError struct {
	Method string
	Path   string
	Code   int
	Status string
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: %s: %s", e.Method, e.Path, e.Status, e.Body)
}

type HeartbeatResp struct {
	OK bool `json:"ok"`
	// Task is the first of Tasks, kept so an agent reading only this
	// field still gets work from a server that hands out several.
	Task  *Task  `json:"task"`
	Tasks []Task `json:"tasks"`
	//: Set when the agent has been killed from Oddjob. It is answered
	//: rather than refused so it can stop, instead of retrying forever
	//: against a 403 it cannot interpret.
	Shutdown bool   `json:"shutdown"`
	Reason   string `json:"reason"`
	//: Whether Oddjob wants this agent's own log shipped back. Absent
	//: from an older server means false, which is the right default:
	//: collecting costs memory on the agent and the lines name the
	//: hosts it is scanning, so it is opt-in and stays opt-in.
	Debug bool `json:"debug"`
	//: What Oddjob says this agent may run at once: the operator's
	//: per-ghost number if they set one, the agent's own assessment
	//: otherwise, with the engagement's ceiling applied on top. Zero
	//: or absent from an older server means "no opinion", which is
	//: not the same as "run nothing" and must not be read as it.
	MaxParallel int `json:"max_parallel"`
	//: Ports this agent should be holding open for callbacks. The
	//: WHOLE desired set, every beat, because reconciliation against
	//: a full list is the only thing that works for an agent that
	//: was offline for an hour: a command stream needs every message
	//: ever sent to have arrived, and for that agent they did not.
	//:
	//: Absent from an older server means "hold nothing", which is
	//: correct -- a server that does not know about listeners has no
	//: listeners to ask for.
	Listeners []shell.Spec `json:"listeners"`
	//: This Ghost's outbound address as Oddjob now records it. When it
	//: differs from what the Ghost last used -- an IP cycle, server- or
	//: operator-driven -- the Ghost re-baselines its block tracker: the
	//: open blocks were measured from the old address and may not hold
	//: from the new one. Absent from an older server means "no change".
	OutboundIP string `json:"outbound_ip,omitempty"`
	//: Oddjob's half of the proxy switch. Absent from an older server
	//: means false, which is the only safe reading: a tunnel into a
	//: client's network is not something to open on a guess.
	ProxyEnabled bool `json:"proxy_enabled"`
	//: Running tasks an operator has asked this agent to stop. Resent on
	//: every beat until acked through HeartbeatReq.CancelAcked. Absent
	//: from an older server, which has nothing to cancel.
	Cancel []int `json:"cancel,omitempty"`
	//: Session ids of the interactive shells the operator has asked this
	//: Ghost to open on its OWN box. The whole set every beat, the same
	//: reconcile model as Listeners: a Ghost that missed a beat is right
	//: within the next, and an id that drops off the list is one the
	//: server no longer wants opened. Absent from an older server means
	//: "open none".
	HostShells []int `json:"host_shells,omitempty"`
	//: Jailed terminals the operator has asked this Ghost to open: a host
	//: shell confined, by an iptables owner rule on a dedicated uid, to one
	//: target's addresses (Cidrs) and nothing else. Same reconcile model as
	//: HostShells, but each carries the leash the Ghost needs to build the
	//: cage BEFORE it spawns the PTY. A SEPARATE field, so a Ghost too old
	//: to understand it opens none rather than an unconfined shell to a
	//: target. Absent from an older server means "open none".
	JailShells []JailShell `json:"jail_shells,omitempty"`
	//: Recordings the operator has opened from the Credentials tab, which
	//: this Ghost should be driving a browser for. The whole desired set
	//: every beat, the same reconcile model as HostShells: an entry that
	//: drops off is one the operator closed, and closing it is the
	//: operation -- nothing asked for means every browser shuts.
	//:
	//: A SEPARATE field from HostShells so a Ghost too old to understand
	//: it opens no browser at all rather than mistaking a job id for a
	//: session id. Absent from an older server means "open none".
	Browsers []BrowserSpec `json:"browsers,omitempty"`
}

// BrowserSpec is one recording: an application to open, and the job it
// belongs to so the server can file what comes back against it.
type BrowserSpec struct {
	//: The recording's job id, as the server knows it.
	Stream int `json:"stream"`
	//: The application's origin. The browser is confined to it.
	Origin string `json:"origin"`
	Nonce  string `json:"nonce"`
	//: AllowInvalidTLS is the plan's word about the application's
	//: certificate: a self-signed or mis-named one is routine on an
	//: engagement network, and a browser that refuses it shows its own
	//: interstitial instead of the client's sign-in page. Per job, never
	//: global.
	AllowInvalidTLS bool `json:"allow_invalid_tls,omitempty"`
}

// JailShell is one jailed terminal the server has asked this Ghost to open:
// a host shell on the Ghost's own box whose egress is confined to Cidrs. Hosts
// are the target's DNS names: the Ghost resolves each (its current addresses
// join the cage) and maps it inside the jail so an operator can reach the
// target by any of its names and still by nothing else. Host is the primary
// name, kept for an older server that sends no Hosts; enforcement is on the
// addresses either way.
type JailShell struct {
	ID    int      `json:"id"`
	Cidrs []string `json:"cidrs"`
	Host  string   `json:"host"`
	Hosts []string `json:"hosts,omitempty"`
}

// DebugLine is one line of the agent's own log, on the agent's clock.
type DebugLine struct {
	At   time.Time `json:"at"`
	Line string    `json:"line"`
}

type debugBatch struct {
	Lines []DebugLine `json:"lines"`
}

// ShipDebug sends collected log lines. The server drops them unless
// debug is on for this agent, so a batch racing the switch is
// harmless rather than something to guard against here.
func (c *Client) ShipDebug(ctx context.Context, lines []DebugLine) error {
	if len(lines) == 0 {
		return nil
	}
	var out struct {
		OK bool `json:"ok"`
	}
	return c.do(ctx, http.MethodPost, "/api/ghosts/debug-lines",
		debugBatch{Lines: lines}, &out)
}

// EnrollReq trades a one-time token for an identity.
type EnrollReq struct {
	EnrollToken  string `json:"enroll_token"`
	PublicKey    string `json:"public_key"`
	KexPublicKey string `json:"kex_public_key,omitempty"`
}

type EnrollResp struct {
	OK                 bool   `json:"ok"`
	AgentID            int    `json:"agent_id"`
	Project            string `json:"project"`
	ServerPublicKey    string `json:"server_public_key"`
	ServerKexPublicKey string `json:"server_kex_public_key"`
	//: The server confirming it recorded our key-agreement half. If
	//: this is false the channel cannot be sealed, and the agent
	//: refuses rather than reporting scans in the clear.
	Sealing        bool   `json:"sealing"`
	ConnectionMode string `json:"connection_mode"`
}

// Enroll runs before there is any identity, so it is the one call that
// carries no credential but the token itself.
func (c *Client) Enroll(ctx context.Context, token, pub, kexPub string) (*EnrollResp, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out EnrollResp
	err := c.do(ctx, "POST", "/api/ghosts/enroll",
		EnrollReq{EnrollToken: token, PublicKey: pub, KexPublicKey: kexPub}, &out)
	return &out, err
}

// Resource is how much of this host one task used, measured around the
// run by the agent itself. Reported with the result so the server can
// keep a per-task cost in its own database and an operator can answer
// "how hard would that scan hit this ghost". Every field is optional:
// a platform or a moment where it could not be measured omits it, and
// a result must never fail to deliver over a missing measurement.
type Resource struct {
	CPUSec       float64 `json:"cpu_seconds,omitempty"`
	MemPeakBytes int64   `json:"mem_peak_bytes,omitempty"`
	NetBytes     int64   `json:"net_bytes,omitempty"`
	DurationSec  float64 `json:"duration_seconds,omitempty"`
}

type Result struct {
	Status   string    `json:"status"` // done | failed | cancelled
	Output   string    `json:"output,omitempty"`
	Stderr   string    `json:"stderr,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	ExitCode int       `json:"exit_code"`
	Error    string    `json:"error,omitempty"`
	Resource *Resource `json:"resource,omitempty"`
	// A child scanner killed by a signal: its number, and whether the
	// cgroup's OOM counter says the kernel's OOM killer sent it. Omitted
	// otherwise. A server that predates them ignores both; one that
	// knows them requeues an OOM kill without spending an attempt.
	KilledSignal int  `json:"killed_signal,omitempty"`
	OOM          bool `json:"oom,omitempty"`
}

// newNonce mirrors the identity package's: 128 bits, used once.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (c *Client) do(ctx context.Context, method, path string,
	body any, out any) error {

	var raw []byte
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding %s: %w", path, err)
		}
		raw, rdr = b, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	var sealKey []byte
	if c.id != nil {
		// Sealed first, then signed, so the signature covers exactly
		// what goes on the wire. The headers carry the timestamp and
		// nonce the binding needs, so they are minted here and reused
		// for both.
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := newNonce()

		if c.id.CanSeal() {
			k, err := c.id.SealKey()
			if err != nil {
				return fmt.Errorf("deriving the seal key: %w", err)
			}
			sealKey = k
			env, err := identity.Seal(k, raw, identity.ChannelBinding(
				"req", c.id.AgentID, method, path, ts, nonce))
			if err != nil {
				// Refused rather than sent in the clear. An agent that
				// cannot seal is an agent that stops talking, not one
				// that quietly downgrades.
				return fmt.Errorf("sealing %s: %w", path, err)
			}
			raw = []byte(env)
			rdr = bytes.NewReader(raw)
			req.Body = io.NopCloser(rdr)
			req.ContentLength = int64(len(raw))
			req.Header.Set(identity.SealedHeader, identity.SealVersion)
		}

		for k, v := range c.id.SignAt(method, path, raw, ts, nonce) {
			req.Header.Set(k, v)
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Ghost (authorised security assessment)")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if sealKey != nil && resp.StatusCode < 300 && resp.Header.Get(identity.SealedHeader) == "" &&
		(strings.HasSuffix(path, "/plan") || strings.Contains(path, "/session/") || strings.HasSuffix(path, "/browser-session")) {
		return fmt.Errorf("%s %s: refusing an unsealed browser response", method, path)
	}
	// A sealed reply has to be opened before anything can be said
	// about it, including whether it is an error.
	if resp.Header.Get(identity.SealedHeader) != "" && sealKey != nil {
		// Read back from the REQUEST, which this client set, so the
		// binding uses the same values the signature did.
		ts := req.Header.Get("X-Ghost-Timestamp")
		nonce := req.Header.Get("X-Ghost-Nonce")
		opened, err := identity.Unseal(sealKey, string(payload),
			identity.ChannelBinding("res", c.id.AgentID, method, path, ts, nonce))
		if err != nil {
			return fmt.Errorf("%s %s: the reply did not open (%w) — it was "+
				"not sealed by the Oddjob this agent enrolled with", method,
				path, err)
		}
		payload = opened
	}

	if resp.StatusCode >= 300 {
		// Carry the server's own message. "401" alone sends people
		// hunting through firewall rules when the answer is that the
		// key was revoked.
		snippet := payload
		if len(snippet) > 600 {
			snippet = snippet[:600]
		}
		return &HTTPError{
			Method: method, Path: path, Code: resp.StatusCode,
			Status: resp.Status, Body: strings.TrimSpace(string(snippet)),
		}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(payload, out)
}

// Register tells the server what this agent is. Idempotent.
func (c *Client) Register(ctx context.Context, r RegisterReq) (*RegisterResp, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out RegisterResp
	if err := c.do(ctx, http.MethodPost, "/api/ghosts/register", r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HeartbeatReq is what the agent says about itself when it checks in.
//
// It beats while it is WORKING as well as while it is idle — a scan can
// run for the better part of an hour, and an agent that goes quiet for
// that long is indistinguishable from one that died. So the beat cannot
// also mean "give me work": readiness is stated here instead.
type HeartbeatReq struct {
	// Ready is false at capacity. The server holds the queue until it
	// is true, so nothing is handed to an agent with nothing free.
	Ready bool `json:"ready"`
	// RunningTask is the first of RunningTasks, for servers that
	// predate running several at once.
	RunningTask int `json:"running_task,omitempty"`
	// RunningTasks is everything in flight. The server trusts this
	// over its own record: the agent is the only side that can be
	// sure, and it is what tells "still going" from "died and came
	// back" — the same silence from outside.
	RunningTasks []int `json:"running_tasks"`
	// SlotsFree is how many more it will take right now.
	SlotsFree int `json:"slots_free"`
	// Capacity is what it decided this host can run at once, and why.
	// Sent every beat because it is re-derived as load changes.
	Capacity       int    `json:"capacity"`
	CapacityReason string `json:"capacity_reason,omitempty"`
	// CannotRun lists task kinds this host cannot hold right now,
	// whatever its slot count says. A free slot is not the same as
	// the memory one task of a given kind needs: nuclei wants 185 MB
	// just to compile its templates, which no amount of pacing
	// reduces.
	//
	// Sent so the SERVER skips them when choosing work. The agent
	// taking one and handing it back would livelock -- the task
	// returns to the pool and the same host takes it again.
	CannotRun []string `json:"unaffordable,omitempty"`
	// Listeners is what became of the ports this agent was told to
	// hold: `[{"id":3,"bound":true}]`.
	//
	// Omitted when there is nothing to say, and the server reads an
	// omission as "no report" rather than as failure -- a listener
	// nobody has reported on stays `pending`, which is the honest
	// state and not a red cross against a port that is very likely
	// fine.
	Listeners []shell.Status `json:"listeners,omitempty"`
	// Pressure fractions in [0,1], for the fleet table's tooltip.
	// -1 means unmeasurable. Sent every beat so the operator hovering
	// a row sees the live figure without opening the agent's logs.
	// No omitempty: a value of 0 is meaningful (100 % used) and must
	// reach the server. An absent field means "this agent predates the
	// measurement", which the backend reads as NULL.
	CPUIdle  float64 `json:"cpu_idle"`
	MemFree  float64 `json:"mem_free"`
	DiskFree float64 `json:"disk_free"`
	// Blocked is every host this Ghost's block tracker has something new
	// to say about: a host it saw answer and then refuse (a WAF, a rate
	// limit), or one that has recovered. Baseline-gated on the Ghost --
	// a host that never answered is never in here -- so the server can
	// trust it as "was working, now is not" without re-deriving it.
	Blocked []blockwatch.Report `json:"blocked,omitempty"`
	// ProxyAllowed is THIS agent's half of the proxy switch
	// (`--proxy` / GHOST_PROXY), reported so that an operator turning
	// proxying on in Oddjob is told when the Ghost will not follow,
	// instead of watching a tunnel that never comes up. Always sent:
	// false is an answer, and the server reads absence as "a build too
	// old to say".
	ProxyAllowed bool `json:"proxy_allowed"`
	// CancelAcked is every id from an earlier beat's `cancel` that this
	// agent has acted on -- stopped, or did not know (already finished,
	// never received). The server stops resending those. Omitted when
	// there is nothing to ack, which is also what an older agent sends.
	CancelAcked []int `json:"cancel_acked,omitempty"`
	// HostShell is whether this agent will open an interactive login
	// shell on its own box (`GHOST_HOST_SHELL`, on by default). Always
	// sent: false is an answer -- the operator turned it off -- and the
	// server reads an absent field as "a build too old to say", which it
	// treats as unknown rather than as yes, so the terminal is not
	// offered on a Ghost that will not serve it.
	HostShell bool `json:"host_shell"`
	// IPv6 is re-checked while the agent runs: an address can be added to
	// or taken from a running host.
	IPv6
}

func (c *Client) Heartbeat(ctx context.Context, req HeartbeatReq) (*HeartbeatResp, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out HeartbeatResp
	if err := c.do(ctx, http.MethodPost, "/api/ghosts/heartbeat", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProbeCallback asks Oddjob to dial a port this agent is holding.
//
// The point is to tell "the target is not vulnerable" apart from "our
// listener was never reachable" -- a cloud security group drops
// inbound 443 by default, and a blocked port produces exactly the
// silence a clean result does.
//
// We name only the port. The address dialled is the outbound address
// this agent reported at registration, read from the server's own
// database, so this cannot be pointed at a third party. The nonce
// comes back so the listener can recognise the probe among real
// callbacks and drop it.
func (c *Client) ProbeCallback(ctx context.Context, port int, proto string) (
	nonce string, sent bool, detail string, err error) {

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out struct {
		Nonce  string `json:"nonce"`
		Sent   bool   `json:"sent"`
		Detail string `json:"detail"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/ghosts/callback/probe",
		map[string]any{"port": port, "proto": proto}, &out); err != nil {
		return "", false, "", err
	}
	return out.Nonce, out.Sent, out.Detail, nil
}

// HeldAssets asks which of these asset URLs Oddjob already holds the
// bytes of, so a re-crawl fetches only what is new.
//
// The saving is traffic at somebody else's host. A second crawl of a
// site used to re-request every bundle it had already stored -- the
// same hundreds of unchanged files, from the client's servers and
// from whatever CDN fronts them, every run.
//
// Scoped by the callback key to this agent's own project, so the
// answer is about this engagement and nothing wider.
func (c *Client) HeldAssets(ctx context.Context, urls []string) ([]string, error) {
	if len(urls) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var out struct {
		Held []string `json:"held"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/ghosts/assets/held",
		map[string]any{"urls": urls}, &out); err != nil {
		return nil, err
	}
	return out.Held, nil
}

// TaskSecret fetches the credential an authenticating proof presents.
//
// **The only call this agent makes that returns a client's
// credential**, and it is deliberately the narrowest one here: it
// names a task, the server checks that this agent was assigned it and
// that the proof behind it declared it needs a credential, and it
// writes an audit entry before answering. See `task_secret` in
// routers/agents.py for the rest of the reasoning.
//
// The value is returned to the caller and goes no further: `runPoc`
// substitutes it into the template file and scrubs it back out of
// anything sent home. It is never logged here -- an error from this
// call is a plumbing failure and cannot contain the key, because the
// fetch did not succeed.
func (c *Client) TaskSecret(ctx context.Context, id int64) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out struct {
		Secret string `json:"secret"`
	}
	if err := c.do(ctx, http.MethodGet,
		fmt.Sprintf("/api/ghosts/tasks/%d/secret", id), nil, &out); err != nil {
		return "", err
	}
	return out.Secret, nil
}

// ValidationSecret fetches the credential a `secret_validate` task checks,
// and the detector that found it, over the same route and the same
// agent identity TaskSecret uses. The server re-checks the engagement's
// authorisation before it answers and audits the release.
func (c *Client) ValidationSecret(ctx context.Context, id int64) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out struct {
		Secret   string `json:"secret"`
		Detector string `json:"detector"`
	}
	if err := c.do(ctx, http.MethodGet,
		fmt.Sprintf("/api/ghosts/tasks/%d/secret", id), nil, &out); err != nil {
		return "", "", err
	}
	return out.Secret, out.Detector, nil
}

// RepoSource fetches what a `repo_pull` task reads, and with what. The
// server asks its authorisation again before it answers and audits the
// release of a credential.
func (c *Client) RepoSource(ctx context.Context, id int64) (tasks.RepoFetch, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out tasks.RepoFetch
	err := c.do(ctx, http.MethodGet,
		fmt.Sprintf("/api/ghosts/tasks/%d/repository", id), nil, &out)
	return out, err
}

// RepoPart sends one piece of a pulled repository. Resending is harmless.
func (c *Client) RepoPart(ctx context.Context, id, offset int64, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return c.do(ctx, http.MethodPost,
		fmt.Sprintf("/api/ghosts/tasks/%d/repository/part", id),
		map[string]any{"offset": offset, "data": data}, nil)
}

// ReplayPlan is what a browser replay is told, and what it is NOT told.
//
// Metadata arrives over the sealed channel, not in task arguments. Values
// remain sealed on the server until the agent reaches a fill step.
type ReplayPlan = livedriver.ReplayPlanWire

// ReplayPlanFor fetches the plan for a replay this agent was assigned.
//
// Separate from the task arguments for the reason above, and gated the
// same way `TaskSecret` is: the server checks the task was assigned to
// this agent and is still live, and audits the read.
func (c *Client) ReplayPlanFor(ctx context.Context, id int64) (*ReplayPlan, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out ReplayPlan
	if err := c.do(ctx, http.MethodGet,
		fmt.Sprintf("/api/ghosts/tasks/%d/plan", id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SessionValue is one step's worth of a recorded flow: a selector and
// either the value to type or the place to click.
//
// It is the only payload of the session store that carries material,
// and it is bound to the nonce of the request that fetched it, so a
// captured reply is not a captured password.
type SessionValue = livedriver.SessionValue

// FetchSessionStep gets the nth step of a replay's recorded flow.
//
// The normal agent channel binds each reply to the direction, agent,
// route, timestamp and nonce of the request that caused it.
//
// Refused by the server once the task is no longer live, so a stale
// queue entry is not a standing grant -- the same rule `task_secret` has.
func (c *Client) FetchSessionStep(ctx context.Context, id int64, n int) (*SessionValue, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out SessionValue
	path := fmt.Sprintf("/api/ghosts/tasks/%d/session/%d", id, n)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// BrowserSession carries a jar only on the enrolled, authenticated sealed
// channel. The caller never puts this payload into the task result/spool.
func (c *Client) BrowserSession(ctx context.Context, id int64, body any, out any) error {
	if c.id == nil || !c.id.CanSeal() {
		return fmt.Errorf("browser sessions require the sealed Ghost channel")
	}
	return c.do(ctx, http.MethodPost, fmt.Sprintf("/api/ghosts/tasks/%d/browser-session", id), body, out)
}

func (c *Client) StartTask(ctx context.Context, id int) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return c.do(ctx, http.MethodPost,
		fmt.Sprintf("/api/ghosts/tasks/%d/start", id), nil, nil)
}

// SubmitResult sends the output home, retrying because the scan has
// already happened: throwing the result away over one bad minute of
// network would mean running it again against the client's estate.
func (c *Client) SubmitResult(ctx context.Context, id int, r Result) error {
	path := fmt.Sprintf("/api/ghosts/tasks/%d/result", id)
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(1<<attempt) * time.Second):
			}
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		err := c.do(rctx, http.MethodPost, path, r, nil)
		cancel()
		if err == nil {
			return nil
		}
		last = err
		// A refusal is final; only transport trouble is worth retrying.
		if strings.Contains(err.Error(), "400 ") ||
			strings.Contains(err.Error(), "401 ") ||
			strings.Contains(err.Error(), "403 ") ||
			strings.Contains(err.Error(), "404 ") ||
			strings.Contains(err.Error(), "422 ") {
			return err
		}
	}
	return fmt.Errorf("after 5 attempts: %w", last)
}

// RetiredReq is a Ghost's last message: it has stopped, and this is
// what it took with it.
type RetiredReq struct {
	Reason string `json:"reason"`
	// Tools uninstalled, tools left because they were already on the
	// host, and tools we could not remove. The third list is the one
	// that matters: it is the cleanup somebody still has to do by hand.
	Removed []string `json:"removed,omitempty"`
	Kept    []string `json:"kept,omitempty"`
	Failed  []string `json:"failed,omitempty"`
}

// Retired tells Oddjob this Ghost has shut down for good.
//
// Best effort and short: it is sent while retiring, and a Ghost that
// hung here would be one that failed to clean up because it could not
// file a report about cleaning up. One attempt, then carry on.
func (c *Client) Retired(ctx context.Context, reason string,
	removed, kept, failed []string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return c.do(ctx, http.MethodPost, "/api/ghosts/retired",
		RetiredReq{Reason: reason, Removed: removed, Kept: kept,
			Failed: failed}, nil)
}
