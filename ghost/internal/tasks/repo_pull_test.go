package tasks

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504: long fixed; serves a test repository
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Local servers and synthetic repositories only.

const fakeToken = "not-a-real-token-5512"

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...) //nolint:gosec // G204: a test
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@acme.example",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@acme.example")
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// synthetic makes <root>/team/app with two commits and a hostile second one.
func synthetic(t *testing.T) (root, head string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git here to serve a repository with")
	}
	root = t.TempDir()
	dir := filepath.Join(root, "team", "app")
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("a.txt", "one\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "one")
	put("src/b.txt", "two\n")
	put(".gitmodules", "[submodule \"x\"]\n\tpath = x\n\turl = ext::sh -c \"touch pwned\"\n")
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "two")
	git(t, dir, "tag", "-a", "v1", "-m", "v1")
	return root, git(t, dir, "rev-parse", "HEAD")
}

func serve(t *testing.T, root string) (*httptest.Server, *[]*http.Request) {
	t.Helper()
	bin, _ := exec.LookPath("git")
	var seen []*http.Request
	back := &cgi.Handler{Path: bin, Args: []string{"http-backend"}, Env: []string{
		"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		if to, ok := strings.CutPrefix(r.URL.Path, "/redir/"); ok {
			http.Redirect(w, r, "https://"+to+"?"+r.URL.RawQuery, http.StatusFound) //nolint:gosec // G710: the point of the test
			return
		}
		if p, ok := strings.CutPrefix(r.URL.Path, "/private"); ok {
			if _, pw, _ := r.BasicAuth(); pw != fakeToken {
				w.Header().Set("WWW-Authenticate", "Basic")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			r.URL.Path = p
		}
		back.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	oldL, oldT := repoAllowLoopback, repoTLS
	repoAllowLoopback, repoTLS = true, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	t.Cleanup(func() { repoAllowLoopback, repoTLS = oldL, oldT })
	return s, &seen
}

// run drives the runner as the agent does. -> result, the pack delivered.
func run(t *testing.T, src RepoFetch) (Result, []byte) {
	t.Helper()
	if src.MaxBytes == 0 {
		src.MaxBytes = 50 << 20
	}
	var got []byte
	oldS, oldP := RepoSource, RepoPart
	t.Cleanup(func() { RepoSource, RepoPart = oldS, oldP })
	RepoSource = func(context.Context, int64) (RepoFetch, error) { return src, nil }
	RepoPart = func(_ context.Context, _, off int64, b []byte) error {
		if off != int64(len(got)) {
			return fmt.Errorf("offset %d with %d held", off, len(got))
		}
		got = append(got, b...)
		return nil
	}
	work := t.TempDir()
	r := runRepoPull(context.Background(), map[string]any{}, work)
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if strings.Contains(r.Output+r.Error+r.Summary+r.Stderr, fakeToken) {
		t.Error("the credential is in the result")
	}
	return r, got
}

func result(t *testing.T, r Result, pack []byte) repoResult {
	t.Helper()
	if r.Status != "done" {
		t.Fatalf("%s: %s", r.Status, r.Error)
	}
	var out repoResult
	if err := json.Unmarshal([]byte(r.Output), &out); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pack)
	if out.SHA256 != hex.EncodeToString(sum[:]) || out.Bytes != int64(len(pack)) {
		t.Fatal("the delivered pack is not the one described")
	}
	return out
}

// commits indexes the pack with real git and counts its commits.
func commits(t *testing.T, pack []byte) int {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "--bare", ".")
	c := exec.Command("git", "index-pack", "--stdin")
	c.Dir, c.Stdin = dir, bytes.NewReader(pack)
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("not a whole pack: %v %s", err, b)
	}
	return strings.Count(git(t, dir, "cat-file", "--batch-all-objects", "--batch-check"), " commit ")
}

func TestRepoPullHTTPS(t *testing.T) {
	root, head := synthetic(t)
	s, seen := serve(t, root)
	src := RepoFetch{URL: s.URL + "/private/team/app", CredKind: "token",
		Username: "git", Secret: fakeToken}
	r, pack := run(t, src)
	out := result(t, r, pack)
	if out.Object != head || out.DefaultBranch != "main" || len(out.Shallow) != 1 {
		t.Fatalf("%+v, want %s", out, head)
	}
	if n := commits(t, pack); n != 1 {
		t.Fatalf("a shallow pull brought %d commits", n)
	}
	for _, q := range *seen {
		if strings.Contains(q.RequestURI, fakeToken) {
			t.Fatal("the token is in a URL")
		}
		if strings.Contains(q.URL.RawQuery+q.RequestURI, "receive-pack") {
			t.Fatal("asked to push")
		}
	}
	src.FullHistory = true
	r, pack = run(t, src)
	out = result(t, r, pack)
	if n := commits(t, pack); n != 2 || len(out.Refs) != 2 || len(out.Shallow) != 0 {
		t.Fatalf("full history: %d commits, %+v", n, out)
	}
	src.FullHistory, src.Ref = false, "v1"
	if r, pack = run(t, src); r.Status != "done" {
		t.Fatal(r.Error)
	}
	_ = result(t, r, pack)
	for want, change := range map[string]func(*RepoFetch){
		"no branch or tag": func(f *RepoFetch) { f.Ref = "nope" },
		"refused access":   func(f *RepoFetch) { f.Secret = "wrong-" + "one" },
		"MB limit":         func(f *RepoFetch) { f.MaxBytes = 10 },
		"credential": func(f *RepoFetch) {
			f.URL = strings.Replace(f.URL, "https://", "https://u:p@", 1)
		},
	} {
		bad := src
		bad.Ref = ""
		change(&bad)
		if r, _ := run(t, bad); r.Status != "failed" || !strings.Contains(r.Error, want) {
			t.Errorf("want %q, got %s: %s", want, r.Status, r.Error)
		}
	}
}

func TestRepoPullSchemes(t *testing.T) {
	for _, u := range []string{"file:///etc", "ext::sh -c id", "git://git.acme.example/a",
		"http://git.acme.example/a/b", "/etc", ""} {
		if r, _ := run(t, RepoFetch{URL: u}); r.Status != "failed" {
			t.Errorf("%q was fetched", u)
		}
	}
}

func TestRepoPullRedirects(t *testing.T) {
	root, _ := synthetic(t)
	s, seen := serve(t, root)
	host := strings.TrimPrefix(s.URL, "https://")
	other := strings.Replace(host, "127.0.0.1", "localhost", 1)
	if r, _ := run(t, RepoFetch{URL: s.URL + "/redir/" + other + "/team/app",
		CredKind: "token", Secret: fakeToken}); r.Status != "failed" {
		t.Error("followed to another host with a credential")
	}
	for _, q := range *seen {
		if _, _, ok := q.BasicAuth(); ok && strings.HasPrefix(q.Host, "localhost") {
			t.Error("the credential was sent to another host")
		}
	}
	if r, _ := run(t, RepoFetch{URL: s.URL + "/redir/169.254.169.254/x/y"}); !strings.Contains(r.Error, "metadata") {
		t.Errorf("metadata: %s", r.Error)
	}
	repoAllowLoopback = false
	if r, _ := run(t, RepoFetch{URL: s.URL + "/team/app"}); !strings.Contains(r.Error, "this host") {
		t.Errorf("loopback: %s", r.Error)
	}
}

func TestRefusedAddr(t *testing.T) {
	for ip, want := range map[string]bool{"127.0.0.1": true, "::1": true, "169.254.169.254": true,
		"fe80::1": true, "0.0.0.0": true, "224.0.0.1": true, "fd00:ec2::254": true,
		"::ffff:127.0.0.1": true, "::ffff:169.254.169.254": true,
		"10.0.0.8": false, "192.0.2.1": false, "2001:db8::1": false} {
		if refusedAddr(net.ParseIP(ip)) != want {
			t.Errorf("%s: want refused=%v", ip, want)
		}
	}
}

// sshGit serves `git-upload-pack` over ssh to one client key.
func sshGit(t *testing.T, root string, client ssh.PublicKey) (addr, hostKey string) {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), client.Marshal()) {
			return nil, fmt.Errorf("unknown key")
		}
		return &ssh.Permissions{}, nil
	}}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range rs {
							var p struct{ Command string }
							if r.Type != "exec" || ssh.Unmarshal(r.Payload, &p) != nil ||
								!strings.HasPrefix(p.Command, "git-upload-pack ") {
								_ = r.Reply(false, nil)
								continue
							}
							_ = r.Reply(true, nil)
							cmd := exec.Command("git", "upload-pack", filepath.Join(root, "team", "app")) //nolint:gosec // G204: a test
							cmd.Stdin, cmd.Stdout = ch, ch
							_ = cmd.Run()
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
							_ = ch.Close()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func TestRepoPullSSH(t *testing.T) {
	root, head := synthetic(t)
	_, _ = serve(t, root)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cpub, _ := ssh.NewPublicKey(pub)
	addr, hostKey := sshGit(t, root, cpub)
	src := RepoFetch{URL: "ssh://git@" + addr + "/team/app", CredKind: "deploy_key",
		Secret: string(pem.EncodeToMemory(block))}
	r, pack := run(t, src)
	out := result(t, r, pack)
	if out.Object != head || out.HostKey != hostKey {
		t.Fatalf("%+v", out)
	}
	src.HostKey = hostKey
	if r, _ = run(t, src); r.Status != "done" {
		t.Fatalf("with the recorded key: %s", r.Error)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	o, _ := ssh.NewSignerFromKey(other)
	src.HostKey = string(ssh.MarshalAuthorizedKey(o.PublicKey()))
	if r, _ = run(t, src); r.Status != "failed" || !strings.Contains(r.Error, "host key") {
		t.Fatalf("a changed host key: %s %s", r.Status, r.Error)
	}
	src.HostKey, src.Secret = "", "-----BEGIN nonsense"
	if r, _ = run(t, src); r.Status != "failed" || strings.Contains(r.Error, "nonsense") {
		t.Fatalf("a bad key: %s", r.Error)
	}
}

func TestRepoPullExposed(t *testing.T) {
	root, head := synthetic(t)
	dir := filepath.Join(root, "team", "app")
	_, _ = serve(t, root)
	files := http.StripPrefix("/site/", http.FileServer(http.Dir(dir)))
	drop := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if drop != "" && strings.HasSuffix(r.URL.Path, drop) {
			_, _ = io.WriteString(w, "<html>not found, but 200</html>")
			return
		}
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	src := RepoFetch{URL: s.URL + "/site/.git", Exposed: true}
	r, pack := run(t, src)
	out := result(t, r, pack)
	if out.Object != head || out.Missing != 0 || commits(t, pack) != 1 {
		t.Fatalf("%+v", out)
	}
	src.FullHistory = true
	r, pack = run(t, src)
	if out = result(t, r, pack); commits(t, pack) != 2 {
		t.Fatalf("history: %+v", out)
	}
	// A site that answers 200 with a page: the object is missing, not wrong.
	src.FullHistory = false
	blob := git(t, dir, "rev-parse", "HEAD:src/b.txt")
	drop = blob[:2] + "/" + blob[2:]
	r, pack = run(t, src)
	if out = result(t, r, pack); out.Missing != 1 {
		t.Fatalf("missing: %+v", out)
	}
	// Packed objects, packed refs.
	drop = ""
	git(t, dir, "gc", "-q")
	git(t, dir, "update-server-info")
	r, pack = run(t, src)
	if out = result(t, r, pack); out.Object != head || out.Missing != 0 {
		t.Fatalf("packed: %+v", out)
	}
	src.URL = s.URL + "/site/src/.git"
	if r, _ = run(t, src); r.Status != "failed" || !strings.Contains(r.Error, "no readable .git") {
		t.Fatalf("nothing there: %s", r.Error)
	}
}

func TestCloneRepoWritesPlainFiles(t *testing.T) {
	root, _ := synthetic(t)
	s, _ := serve(t, root)
	work := t.TempDir()
	dir, err := cloneRepo(context.Background(), s.URL+"/team/app", "", work)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "src", "b.txt")) //nolint:gosec // G304: a test
	if err != nil || string(b) != "two\n" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "link")); err == nil {
		t.Fatal("a symbolic link was written")
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
		t.Fatal("a .git directory was written")
	}
}

func TestSafeRepoPath(t *testing.T) {
	for p, want := range map[string]bool{"a/b.txt": true, "../x": false, "a/../b": false,
		"/x": false, ".git/config": false, "a/.GIT. /x": false, "a\\b": false, "": false,
		".github/x": true} {
		if safeRepoPath(p) != want {
			t.Errorf("%q: want %v", p, want)
		}
	}
}

// A submodule names a server of its own. It is left alone, so the credential
// goes nowhere but the repository it was given for.
func TestRepoPullLeavesSubmodules(t *testing.T) {
	root, _ := synthetic(t)
	s, seen := serve(t, root)
	dir := filepath.Join(root, "team", "app")
	other := strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	mods := "[submodule \"sub\"]\n\tpath = sub\n\turl = " + other + "/team/sub\n"
	if err := os.WriteFile(filepath.Join(dir, ".gitmodules"), []byte(mods), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", ".gitmodules")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",sub")
	git(t, dir, "commit", "-q", "-m", "submodule")
	r, _ := run(t, RepoFetch{URL: s.URL + "/private/team/app", CredKind: "token",
		Username: "git", Secret: fakeToken})
	if r.Status != "done" {
		t.Fatal(r.Error)
	}
	for _, q := range *seen {
		if !strings.HasPrefix(q.RequestURI, "/private/team/app") || strings.HasPrefix(q.Host, "localhost") {
			t.Errorf("asked for %s%s", q.Host, q.RequestURI)
		}
	}
}
