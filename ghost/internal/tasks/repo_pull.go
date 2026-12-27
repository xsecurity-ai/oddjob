package tasks

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/go-git/go-git/v5/storage/filesystem"
	"golang.org/x/crypto/ssh"
)

// Fetching a source code repository.
//
// The task names a repository by number. The address, the branch and the
// credential come over this agent's sealed channel (RepoSource), so none of
// them is in a task row, and what comes home is a pack file: compressed git
// objects that this host never unpacks into files.
//
// There is no git binary here and none is wanted. The protocol is spoken in
// process, so there is no argument list for a token to appear in, no git
// config, no hook, filter, submodule or `ext::` helper that could run, and
// nothing to escape from. Only the fetch half of the protocol is used: no
// function in this file can push.

func init() { Runners["repo_pull"] = runRepoPull }

// RepoFetch is what the server releases for one running repo_pull task.
type RepoFetch struct {
	URL         string `json:"url"`
	Ref         string `json:"ref"`
	FullHistory bool   `json:"full_history"`
	Exposed     bool   `json:"exposed"`
	MaxBytes    int64  `json:"max_bytes"`
	CredKind    string `json:"cred_kind"`
	Username    string `json:"username"`
	Secret      string `json:"secret"`
	HostKey     string `json:"host_key"`
}

// RepoSource and RepoPart are set by the agent, like TaskSecret. Nil means
// nothing can be fetched or delivered, and the task says so.
var (
	RepoSource func(ctx context.Context, taskID int64) (RepoFetch, error)
	RepoPart   func(ctx context.Context, taskID, offset int64, data []byte) error
)

const (
	repoPartBytes    = 4 << 20
	repoTimeLimit    = time.Hour
	repoMaxRefs      = 5000
	repoMaxRedirects = 3
)

// repoAllowLoopback is for tests, whose servers are on this machine.
var repoAllowLoopback = false

// repoTLS is a test seam for the trusted roots. Nil is the system's.
var repoTLS *tls.Config

type repoResult struct {
	Object        string            `json:"object"`
	SHA256        string            `json:"sha256"`
	Bytes         int64             `json:"bytes"`
	Refs          map[string]string `json:"refs"`
	Shallow       []string          `json:"shallow"`
	DefaultBranch string            `json:"default_branch,omitempty"`
	HostKey       string            `json:"host_key,omitempty"`
	Missing       int               `json:"missing,omitempty"`
}

func runRepoPull(ctx context.Context, args map[string]any, workDir string) Result {
	if RepoSource == nil || RepoPart == nil {
		return failed("this agent has no way to collect or deliver a repository")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout(args, repoTimeLimit))
	defer cancel()
	id := int64(intArg(args, TaskIDKey, 0))
	src, err := RepoSource(ctx, id)
	if err != nil {
		return failed("the repository was not released: %s", tail(err.Error(), 300))
	}
	pack := filepath.Join(workDir, "repository.pack")
	defer func() { _ = os.Remove(pack) }()
	res, err := fetchRepo(ctx, src, pack, workDir)
	if err != nil {
		return failed("%s", scrubSecret(err.Error(), src.Secret))
	}
	if err := sendRepo(ctx, id, pack, res); err != nil {
		return failed("sending the copy home: %s", scrubSecret(tail(err.Error(), 300), src.Secret))
	}
	out, err := json.Marshal(res)
	if err != nil {
		return failed("encoding the result: %v", err)
	}
	return Result{Status: "done", Output: string(out),
		Summary: fmt.Sprintf("pulled %d KB at %.12s", res.Bytes/1024, res.Object)}
}

// scrubSecret is the last line of defense: no error built here includes a
// credential, but a library's might one day quote a header.
func scrubSecret(s, secret string) string {
	if t := strings.TrimSpace(secret); len(t) >= 4 {
		s = strings.ReplaceAll(s, t, "[removed]")
	}
	return s
}

func fetchRepo(ctx context.Context, src RepoFetch, pack, workDir string) (*repoResult, error) {
	if src.MaxBytes <= 0 {
		return nil, errors.New("the server gave no size limit")
	}
	u, err := url.Parse(src.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("the repository's address is not valid")
	}
	if u.Scheme != "ssh" && u.User != nil {
		return nil, errors.New("refusing an address that carries a credential")
	}
	switch {
	case src.Exposed && (u.Scheme == "http" || u.Scheme == "https"):
		return fetchExposed(ctx, src, u, pack, workDir)
	case !src.Exposed && u.Scheme == "https":
		return fetchHTTPS(ctx, src, pack)
	case !src.Exposed && u.Scheme == "ssh":
		return fetchSSH(ctx, src, u, pack)
	}
	return nil, fmt.Errorf("%q addresses are not fetched", u.Scheme)
}

// ----------------------------------------------------------------- where

// refusedAddr says whether an address is never a repository server. A
// private one can be: reaching a client's internal GitLab is a reason to
// fetch from here at all. This host itself and the cloud's metadata service
// are not.
func refusedAddr(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip.IsLoopback() {
		return !repoAllowLoopback
	}
	// The IPv6 metadata address, which is in the private range.
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

// guardDial runs on the address actually being connected to, after
// resolution, so a name cannot answer one way when checked and another
// when used.
func guardDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if refusedAddr(net.ParseIP(host)) {
		return errRefusedAddr
	}
	return nil
}

var errRefusedAddr = errors.New("the address is this host, link-local or a " +
	"metadata service, which is not fetched from")

func repoHTTP(insecure bool, redirect func(*http.Request, []*http.Request) error) *http.Client {
	d := &net.Dialer{Timeout: 20 * time.Second, Control: guardDial}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if repoTLS != nil {
		conf = repoTLS.Clone()
	}
	// Only for an exposed .git, read from the target's own site with no
	// credential, where a broken certificate is the target's and usual.
	conf.InsecureSkipVerify = insecure //nolint:gosec // G402: see above; never with a credential
	return &http.Client{CheckRedirect: redirect, Transport: &http.Transport{
		DialContext: d.DialContext, TLSClientConfig: conf,
		TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 2 * time.Minute,
		MaxIdleConnsPerHost: 8, ForceAttemptHTTP2: true}}
}

// ----------------------------------------------------------------- https

func fetchHTTPS(ctx context.Context, src RepoFetch, pack string) (*repoResult, error) {
	ep, err := transport.NewEndpoint(src.URL)
	if err != nil {
		return nil, errors.New("the repository's address is not valid")
	}
	var auth transport.AuthMethod
	if src.Secret != "" {
		auth = &githttp.BasicAuth{Username: src.Username, Password: src.Secret}
	}
	cl := repoHTTP(false, func(r *http.Request, via []*http.Request) error {
		if len(via) > repoMaxRedirects {
			return errors.New("the server redirected too many times")
		}
		if r.URL.Scheme != "https" {
			return errors.New("the server redirected to an address that is not https")
		}
		if auth != nil && r.URL.Host != via[0].URL.Host {
			return errors.New("the server redirected to another host, which is not " +
				"sent this credential")
		}
		return nil
	})
	defer cl.CloseIdleConnections()
	return fetchPack(ctx, githttp.NewClient(cl), ep, auth, src, pack)
}

// ------------------------------------------------------------------- ssh

// noSSHConfig stops go-git reading ~/.ssh/config, where a Host block could
// send the key somewhere else.
type noSSHConfig struct{}

func (noSSHConfig) Get(_, _ string) string { return "" }

type repoKey struct {
	*gitssh.PublicKeys
	pinned ssh.PublicKey
	seen   string
}

func (k *repoKey) ClientConfig() (*ssh.ClientConfig, error) {
	c := &ssh.ClientConfig{User: k.User, Timeout: 20 * time.Second,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(k.Signer)}}
	c.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		k.seen = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if k.pinned != nil && string(key.Marshal()) != string(k.pinned.Marshal()) {
			return errors.New("the server's host key is not the one recorded for " +
				"this repository; nothing was sent")
		}
		return nil
	}
	if k.pinned != nil {
		// Otherwise a server with several keys may offer another of its own.
		c.HostKeyAlgorithms = hostAlgorithms(k.pinned.Type())
	}
	return c, nil
}

func hostAlgorithms(t string) []string {
	if t == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{t}
}

// parseHostKey reads `type base64`, or a known_hosts line with names first.
func parseHostKey(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)); err == nil {
		return k, nil
	}
	if _, _, k, _, _, err := ssh.ParseKnownHosts([]byte(s)); err == nil {
		return k, nil
	}
	return nil, errors.New("the recorded host key cannot be read")
}

func fetchSSH(ctx context.Context, src RepoFetch, u *url.URL, pack string) (*repoResult, error) {
	if src.CredKind != "deploy_key" || src.Secret == "" {
		return nil, errors.New("an ssh address needs a deploy key")
	}
	user := "git"
	if u.User != nil && u.User.Username() != "" {
		user = u.User.Username()
	}
	keys, err := gitssh.NewPublicKeys(user, []byte(src.Secret), "")
	if err != nil {
		// Not the parser's text: it can describe the key.
		return nil, errors.New("the deploy key cannot be read; it must be an " +
			"unencrypted private key")
	}
	auth := &repoKey{PublicKeys: keys}
	if auth.pinned, err = parseHostKey(src.HostKey); err != nil {
		return nil, err
	}
	ep, err := transport.NewEndpoint(src.URL)
	if err != nil {
		return nil, errors.New("the repository's address is not valid")
	}
	// go-git dials by itself, so the address is chosen and checked here and
	// is what it is given.
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil || len(ips) == 0 {
		return nil, errors.New("the repository's host does not resolve from here")
	}
	for _, ip := range ips {
		if refusedAddr(ip.IP) {
			return nil, errRefusedAddr
		}
	}
	ep.Host = ips[0].IP.String()
	gitssh.DefaultSSHConfig = noSSHConfig{}
	res, err := fetchPack(ctx, gitssh.NewClient(nil), ep, auth, src, pack)
	if err != nil {
		return nil, err
	}
	res.HostKey = auth.seen
	return res, nil
}

// ------------------------------------------------------------ the protocol

func fetchPack(ctx context.Context, tr transport.Transport, ep *transport.Endpoint,
	auth transport.AuthMethod, src RepoFetch, pack string) (*repoResult, error) {

	sess, err := tr.NewUploadPackSession(ep, auth)
	if err != nil {
		return nil, explain(err)
	}
	defer func() { _ = sess.Close() }()
	adv, err := sess.AdvertisedReferencesContext(ctx)
	if err != nil {
		return nil, explain(err)
	}
	res := &repoResult{Refs: map[string]string{}, Shallow: []string{}}
	for _, v := range adv.Capabilities.Get(capability.SymRef) {
		if to, ok := strings.CutPrefix(v, "HEAD:refs/heads/"); ok {
			res.DefaultBranch = to
		}
	}
	want, err := chooseRef(adv, src.Ref)
	if err != nil {
		return nil, err
	}
	res.Object = want.String()

	req := packp.NewUploadPackRequestFromCapabilities(adv.Capabilities)
	// The pack is kept as it arrives, so no progress channel to separate
	// from it, and no deltas against objects this host does not have.
	for _, c := range []capability.Capability{capability.Sideband,
		capability.Sideband64k, capability.ThinPack} {
		req.Capabilities.Delete(c)
	}
	req.Wants = []plumbing.Hash{want}
	if src.FullHistory {
		names := make([]string, 0, len(adv.References))
		for n := range adv.References {
			if strings.HasPrefix(n, "refs/heads/") || strings.HasPrefix(n, "refs/tags/") {
				names = append(names, n)
			}
		}
		if len(names) > repoMaxRefs {
			return nil, fmt.Errorf("the repository has more than %d branches and tags; "+
				"pull one branch without full history", repoMaxRefs)
		}
		sort.Strings(names)
		have := map[plumbing.Hash]bool{want: true}
		for _, n := range names {
			h := adv.References[n]
			res.Refs[n] = h.String()
			if !have[h] {
				have[h] = true
				req.Wants = append(req.Wants, h)
			}
		}
	} else if adv.Capabilities.Supports(capability.Shallow) {
		if err := req.Capabilities.Set(capability.Shallow); err != nil {
			return nil, err
		}
		req.Depth = packp.DepthCommits(1)
	}
	resp, err := sess.UploadPack(ctx, req)
	if err != nil {
		return nil, explain(err)
	}
	defer func() { _ = resp.Close() }()
	for _, h := range resp.Shallows {
		res.Shallow = append(res.Shallow, h.String())
	}
	return res, savePack(resp, pack, src.MaxBytes, res)
}

func chooseRef(adv *packp.AdvRefs, ref string) (plumbing.Hash, error) {
	if ref == "" {
		if adv.Head != nil {
			return *adv.Head, nil
		}
		return plumbing.ZeroHash, errors.New("the repository is empty, or has no " +
			"default branch; name a branch")
	}
	for _, n := range []string{"refs/heads/" + ref, "refs/tags/" + ref, ref} {
		if h, ok := adv.References[n]; ok {
			return h, nil
		}
	}
	if plumbing.IsHash(ref) {
		return plumbing.NewHash(ref), nil
	}
	return plumbing.ZeroHash, errors.New("there is no branch or tag of that name")
}

func explain(err error) error {
	switch {
	case errors.Is(err, errRefusedAddr):
		return errRefusedAddr
	case errors.Is(err, transport.ErrAuthenticationRequired),
		errors.Is(err, transport.ErrAuthorizationFailed):
		return errors.New("the provider refused access: it is private, or the " +
			"credential is not accepted")
	case errors.Is(err, transport.ErrRepositoryNotFound):
		return errors.New("not found. A private repository looks like this without " +
			"a credential that can read it")
	case errors.Is(err, transport.ErrEmptyRemoteRepository):
		return errors.New("the repository is empty")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the server took too long")
	}
	return fmt.Errorf("the fetch failed: %s", tail(err.Error(), 300))
}

func savePack(r io.Reader, path string, limit int64, res *repoResult) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: our own work dir
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, limit+1))
	if err != nil {
		return explain(err)
	}
	if n > limit {
		return fmt.Errorf("the repository is over the %d MB limit", limit>>20)
	}
	if n == 0 {
		return errors.New("the server sent nothing")
	}
	res.Bytes, res.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	return f.Close()
}

func sendRepo(ctx context.Context, id int64, pack string, res *repoResult) error {
	f, err := os.Open(pack) //nolint:gosec // G304: our own work dir
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, repoPartBytes)
	for off := int64(0); off < res.Bytes; {
		n, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		for try := 1; ; try++ {
			if err = RepoPart(ctx, id, off, buf[:n]); err == nil {
				break
			}
			if try == 4 || ctx.Err() != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(try*try) * time.Second):
			}
		}
		off += int64(n)
	}
	return nil
}

// --------------------------------------------------------- an exposed .git

const (
	exposedMaxObjects = 100_000
	exposedFileCap    = 64 << 20
)

// exposedRepo rebuilds a repository from a `.git` directory a web server
// hands out file by file. Every object is checked against its own name, so
// an error page is not mistaken for one, and what the server does not have
// is counted and left out.
type exposedRepo struct {
	ctx   context.Context
	cl    *http.Client
	base  string
	st    *filesystem.Storage
	limit int64
	got   int64
	miss  int
}

func fetchExposed(ctx context.Context, src RepoFetch, u *url.URL, pack, workDir string) (*repoResult, error) {
	dir := filepath.Join(workDir, "objects")
	defer func() { _ = os.RemoveAll(dir) }()
	x := &exposedRepo{ctx: ctx, base: strings.TrimRight(u.String(), "/"), limit: src.MaxBytes,
		st: filesystem.NewStorage(osfs.New(dir), cache.NewObjectLRU(16*cache.MiByte)),
		cl: repoHTTP(true, func(*http.Request, []*http.Request) error {
			// A redirect is a login page or a front page, not an object.
			return http.ErrUseLastResponse
		})}
	defer x.cl.CloseIdleConnections()

	head, branch, err := x.head(src.Ref)
	if err != nil {
		return nil, err
	}
	x.packs()
	res := &repoResult{Object: head.String(), Refs: map[string]string{},
		Shallow: []string{}, DefaultBranch: branch}
	found, err := x.walk(head, src.FullHistory, res)
	if err != nil {
		return nil, err
	}
	res.Missing = x.miss
	pr, pw := io.Pipe()
	go func() {
		_, err := packfile.NewEncoder(pw, x.st, false).Encode(found, 0)
		_ = pw.CloseWithError(err)
	}()
	defer func() { _ = pr.Close() }()
	return res, savePack(pr, pack, src.MaxBytes, res)
}

func (x *exposedRepo) open(path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(x.ctx, http.MethodGet, x.base+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := x.cl.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("the site answered %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (x *exposedRepo) get(path string, limit int64) ([]byte, error) {
	body, err := x.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, explain(err)
	}
	if int64(len(b)) > limit {
		return nil, errors.New("a file is over the size limit")
	}
	if x.got += int64(len(b)); x.got > x.limit {
		return nil, errOverLimit
	}
	return b, nil
}

var errOverLimit = errors.New("the repository is over the size limit")

func (x *exposedRepo) head(ref string) (plumbing.Hash, string, error) {
	none := plumbing.ZeroHash
	raw, err := x.get("HEAD", 4096)
	if err != nil {
		return none, "", fmt.Errorf("there is no readable .git there: %w", err)
	}
	line := strings.TrimSpace(string(raw))
	name, symbolic := strings.CutPrefix(line, "ref: ")
	if !symbolic && !plumbing.IsHash(line) {
		return none, "", errors.New("there is no readable .git there: HEAD is something else")
	}
	branch := ""
	if symbolic {
		branch = strings.TrimPrefix(name, "refs/heads/")
	}
	switch {
	case plumbing.IsHash(ref):
		return plumbing.NewHash(ref), branch, nil
	case ref != "":
		name = "refs/heads/" + ref
	case !symbolic:
		return plumbing.NewHash(line), "", nil
	}
	if !strings.HasPrefix(name, "refs/") || strings.Contains(name, "..") ||
		strings.ContainsAny(name, "?#%\\ ") {
		return none, "", errors.New("HEAD names something that is not a branch")
	}
	if raw, err = x.get(name, 4096); err == nil {
		if s := strings.TrimSpace(string(raw)); plumbing.IsHash(s) {
			return plumbing.NewHash(s), branch, nil
		}
	}
	if raw, err = x.get("packed-refs", 8<<20); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			if h, n, ok := strings.Cut(sc.Text(), " "); ok && n == name && plumbing.IsHash(h) {
				return plumbing.NewHash(h), branch, nil
			}
		}
	}
	return none, "", errors.New("the site does not show which commit that branch is at")
}

// packs takes in any pack files the site lists. Best effort: most exposed
// directories hold loose objects, and a pack that cannot be read is what
// `walk` will then report missing.
func (x *exposedRepo) packs() {
	raw, err := x.get("objects/info/packs", 1<<20)
	if err != nil {
		return
	}
	for i, ln := range strings.Split(string(raw), "\n") {
		name, ok := strings.CutPrefix(strings.TrimSpace(ln), "P ")
		if !ok || i > 50 || !packName(name) {
			continue
		}
		body, err := x.open("objects/pack/" + name)
		if err != nil {
			continue
		}
		// To disk as it arrives. One cut off at the limit does not parse.
		n := &counted{r: io.LimitReader(body, x.limit-x.got)}
		_ = packfile.UpdateObjectStorage(x.st, n)
		x.got += n.n
		_ = body.Close()
	}
}

type counted struct {
	r io.Reader
	n int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func packName(s string) bool {
	h, ok := strings.CutPrefix(strings.TrimSuffix(s, ".pack"), "pack-")
	return ok && strings.HasSuffix(s, ".pack") && plumbing.IsHash(h)
}

func (x *exposedRepo) object(h plumbing.Hash) (plumbing.EncodedObject, error) {
	if o, err := x.st.EncodedObject(plumbing.AnyObject, h); err == nil {
		return o, nil
	}
	s := h.String()
	raw, err := x.get("objects/"+s[:2]+"/"+s[2:], exposedFileCap)
	if err != nil {
		return nil, err
	}
	o, err := looseObject(raw, h, x.st.NewEncodedObject())
	if err != nil {
		return nil, err
	}
	if _, err := x.st.SetEncodedObject(o); err != nil {
		return nil, err
	}
	return o, nil
}

// walk collects the objects of one commit, or of its whole history.
func (x *exposedRepo) walk(head plumbing.Hash, history bool, res *repoResult) ([]plumbing.Hash, error) {
	var found []plumbing.Hash
	seen := map[plumbing.Hash]bool{}
	queue := []plumbing.Hash{head}
	for len(queue) > 0 {
		h := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if seen[h] {
			continue
		}
		seen[h] = true
		if len(seen) > exposedMaxObjects {
			return nil, fmt.Errorf("the repository has more than %d objects", exposedMaxObjects)
		}
		if err := x.ctx.Err(); err != nil {
			return nil, explain(err)
		}
		o, err := x.object(h)
		if errors.Is(err, errOverLimit) || errors.Is(err, errRefusedAddr) {
			return nil, err
		}
		if err != nil {
			if h == head {
				return nil, fmt.Errorf("the site does not serve the commit itself: %w", err)
			}
			x.miss++
			continue
		}
		found = append(found, h)
		switch o.Type() {
		case plumbing.CommitObject:
			c, err := object.DecodeCommit(x.st, o)
			if err != nil {
				return nil, errors.New("the commit cannot be read")
			}
			queue = append(queue, c.TreeHash)
			if history {
				queue = append(queue, c.ParentHashes...)
			} else {
				res.Shallow = append(res.Shallow, h.String())
			}
		case plumbing.TagObject:
			if t, err := object.DecodeTag(x.st, o); err == nil {
				queue = append(queue, t.Target)
			}
		case plumbing.TreeObject:
			t, err := object.DecodeTree(x.st, o)
			if err != nil {
				x.miss++
				continue
			}
			for _, e := range t.Entries {
				if e.Mode.IsFile() || e.Mode.String() == "0040000" {
					queue = append(queue, e.Hash)
				}
			}
		}
	}
	return found, nil
}
