package tasks

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/happyhackingspace/dit"
)

// The knowledge base: katana's page-type and form classifier.
//
// katana enables it with `Options.KnowledgeBase`, which calls
// dit.New(). That looks for `model.json` in the current directory and
// its parents, then in $HOME/.dit, and if it finds none it DOWNLOADS
// one (from dit.ModelURL, a Hugging Face dataset) into $HOME/.dit. On
// a ghost that is the wrong place twice: $HOME is not the agent's
// directory and may not be writable, and an unrelated `model.json`
// further up the tree would be loaded as if it were the classifier.
//
// So the model is kept under the ghost's work dir, fetched there once
// per host, and handed to katana as `CrawlerOptions.DitClassifier`
// after NewCrawlerOptions -- which is exactly the field katana itself
// would have filled. A host that cannot reach the download (egress
// blocked, which inside a client's estate is normal) crawls without
// classification and says so in the result; it does not fail.

var (
	ditMu     sync.Mutex
	ditLoaded = map[string]*dit.Classifier{}
	// When the last fetch failed. A host whose egress is blocked would
	// otherwise spend up to dit's one-minute download timeout at the
	// start of every crawl it runs, holding the lock while it did.
	ditFailedAt = map[string]time.Time{}
	// What fetches the model. A variable so tests can stand in for the
	// network.
	ditDownload = dit.Download
)

// katanaClassifier returns the classifier, loading or fetching it into
// workDir/dit/model.json. The error is reported, never fatal.
func katanaClassifier(workDir string) (*dit.Classifier, error) {
	if workDir == "" {
		return nil, fmt.Errorf("no work dir to keep the model in")
	}
	dir := filepath.Join(workDir, "dit")
	path := filepath.Join(dir, "model.json")

	ditMu.Lock()
	defer ditMu.Unlock()
	if c := ditLoaded[path]; c != nil {
		return c, nil
	}
	if _, err := os.Stat(path); err != nil {
		if at, ok := ditFailedAt[path]; ok && time.Since(at) < time.Hour {
			return nil, fmt.Errorf("classifier model unavailable: the "+
				"fetch from %s failed %s ago and is retried hourly",
				dit.ModelURL, time.Since(at).Round(time.Second))
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("model dir: %w", err)
		}
		// Downloaded beside the destination and renamed into place, so
		// an interrupted fetch never leaves a truncated model that the
		// next task would load and fail on for ever.
		tmp := path + ".part"
		if err := ditDownload(tmp); err != nil {
			_ = os.Remove(tmp)
			ditFailedAt[path] = time.Now()
			return nil, fmt.Errorf("could not fetch the classifier model "+
				"from %s: %w", dit.ModelURL, err)
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("model: %w", err)
		}
	}
	c, err := dit.Load(path)
	if err != nil {
		// A model that will not load is removed so the next task
		// fetches a fresh one, rather than every crawl on this host
		// failing to classify against the same broken file.
		_ = os.Remove(path)
		return nil, fmt.Errorf("classifier model did not load: %w", err)
	}
	ditLoaded[path] = c
	delete(ditFailedAt, path)
	return c, nil
}
