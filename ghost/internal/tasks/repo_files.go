package tasks

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

const (
	cloneMaxBytes = 500 << 20
	cloneMaxFiles = 50_000
)

// looseObject decodes `zlib("<type> <size>\0<body>")` and checks that it
// hashes to the name it was asked for by.
func looseObject(raw []byte, want plumbing.Hash, into plumbing.EncodedObject) (plumbing.EncodedObject, error) {
	z, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("not a git object")
	}
	defer func() { _ = z.Close() }()
	b, err := io.ReadAll(io.LimitReader(z, exposedFileCap+1))
	if err != nil || len(b) > exposedFileCap {
		return nil, errors.New("not a git object, or too large")
	}
	head, body, ok := bytes.Cut(b, []byte{0})
	kind, size, ok2 := strings.Cut(string(head), " ")
	n, err := strconv.ParseInt(size, 10, 64)
	if !ok || !ok2 || err != nil || n != int64(len(body)) {
		return nil, errors.New("not a git object")
	}
	t, err := plumbing.ParseObjectType(kind)
	if err != nil || plumbing.ComputeHash(t, body) != want {
		return nil, errors.New("not the object it was asked for by")
	}
	into.SetType(t)
	into.SetSize(n)
	w, err := into.Writer()
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(body); err != nil {
		return nil, err
	}
	return into, w.Close()
}

// cloneRepo fetches one commit of a repository in process and writes its
// plain files under workDir/repo. No git binary is needed (this image has
// none), and no link, submodule, hook or filter in it takes effect.
func cloneRepo(ctx context.Context, rawURL, branch, workDir string) (string, error) {
	src := RepoFetch{URL: rawURL, Ref: branch, MaxBytes: cloneMaxBytes}
	pack := filepath.Join(workDir, "repo.pack")
	defer func() { _ = os.Remove(pack) }()
	res, err := fetchRepo(ctx, src, pack, workDir)
	if err != nil {
		return "", err
	}
	store := filepath.Join(workDir, "repo.objects")
	defer func() { _ = os.RemoveAll(store) }()
	st := filesystem.NewStorage(osfs.New(store), cache.NewObjectLRU(16*cache.MiByte))
	f, err := os.Open(pack) //nolint:gosec // G304: our own work dir
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if err := packfile.UpdateObjectStorage(st, f); err != nil {
		return "", errors.New("the copy could not be read")
	}
	dir := filepath.Join(workDir, "repo")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	return dir, writeFiles(st, plumbing.NewHash(res.Object), dir)
}

func writeFiles(st *filesystem.Storage, h plumbing.Hash, dir string) error {
	if t, err := object.GetTag(st, h); err == nil {
		h = t.Target
	}
	c, err := object.GetCommit(st, h)
	if err != nil {
		return errors.New("the commit is not in the copy")
	}
	t, err := c.Tree()
	if err != nil {
		return errors.New("the commit's files are not in the copy")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	w := object.NewTreeWalker(t, true, nil)
	defer w.Close()
	var files int
	var total int64
	for {
		name, e, err := w.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("the commit's files cannot be listed")
		}
		if (e.Mode != filemode.Regular && e.Mode != filemode.Executable &&
			e.Mode != filemode.Deprecated) || !safeRepoPath(name) {
			continue
		}
		b, err := object.GetBlob(st, e.Hash)
		if err != nil {
			continue
		}
		files++
		if total += b.Size; files > cloneMaxFiles || total > cloneMaxBytes {
			return fmt.Errorf("the repository is over %d files or %d MB unpacked",
				cloneMaxFiles, cloneMaxBytes>>20)
		}
		if err := writeBlob(root, filepath.FromSlash(name), b); err != nil {
			continue
		}
	}
}

func writeBlob(root *os.Root, name string, b *object.Blob) error {
	if d := filepath.Dir(name); d != "." {
		if err := root.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	r, err := b.Reader()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(f, r)
	return err
}

func safeRepoPath(p string) bool {
	if p == "" || len(p) > 1000 || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." ||
			strings.EqualFold(strings.TrimRight(part, ". "), ".git") {
			return false
		}
	}
	return true
}
