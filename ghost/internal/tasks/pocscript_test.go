package tasks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func scriptVerdict(t *testing.T, r Result) map[string]any {
	t.Helper()
	var body map[string]map[string]any
	if err := json.Unmarshal([]byte(r.Output), &body); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, r.Output)
	}
	return body["poc"]
}

func liveServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func needBash(t *testing.T) {
	t.Helper()
	if _, err := lookInterpreter("bash"); err != nil {
		t.Skip("no bash here")
	}
}

func TestScriptPocExitContract(t *testing.T) {
	needBash(t)
	url := liveServer(t)
	for _, c := range []struct {
		script string
		want   int
	}{
		{`[ -n "$POC_TARGET" ] && exit 0`, PocReproduced},
		{"exit 1", PocFixed},
		{"exit 7", PocUnknown},
	} {
		r := runPoc(context.Background(), map[string]any{
			"language": "bash", "template": c.script, "url": url}, t.TempDir())
		if r.ExitCode != c.want {
			t.Errorf("%q: exit %d, want %d (%s)", c.script, r.ExitCode, c.want, r.Output)
		}
	}
}

func TestScriptPocTargetDownIsUnknownNotFixed(t *testing.T) {
	needBash(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "template": "exit 1", "url": url}, t.TempDir())
	if r.ExitCode != PocUnknown {
		t.Fatalf("a down host read as %d, want could-not-test", r.ExitCode)
	}
}

func TestScriptPocTimeout(t *testing.T) {
	needBash(t)
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "template": "sleep 30 & sleep 30; exit 0",
		"url": liveServer(t), "timeout_seconds": float64(1)}, t.TempDir())
	why, _ := scriptVerdict(t, r)["why"].(string)
	if r.ExitCode != PocUnknown || !strings.Contains(why, "stopped") {
		t.Fatalf("timeout: %d %s", r.ExitCode, r.Output)
	}
}

func TestScriptPocNoInterpreter(t *testing.T) {
	old := interpreter["python"]
	interpreter["python"] = "no-such-python-oj"
	defer func() { interpreter["python"] = old }()
	r := runPoc(context.Background(), map[string]any{
		"language": "python", "template": "print(1)", "url": liveServer(t)}, t.TempDir())
	if r.ExitCode != PocUnknown {
		t.Fatalf("missing interpreter read as %d", r.ExitCode)
	}
}

func TestScriptPocSecretIsEnvAndRedacted(t *testing.T) {
	needBash(t)
	old := TaskSecret
	TaskSecret = func(context.Context, int64) (string, error) { return "hunter2-SECRET", nil }
	defer func() { TaskSecret = old }()
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "needs_secret": true,
		"template": `echo "got $POC_SECRET"; [ "$POC_SECRET" = hunter2-SECRET ]`,
		"url":      liveServer(t)}, t.TempDir())
	if r.ExitCode != PocReproduced {
		t.Fatalf("secret not delivered: %d %s", r.ExitCode, r.Output)
	}
	if strings.Contains(r.Output, "hunter2") || strings.Contains(r.Summary, "hunter2") {
		t.Fatalf("secret leaked into the result: %s", r.Output)
	}
}

func TestScriptPocPython(t *testing.T) {
	if _, err := lookInterpreter("python3"); err != nil {
		t.Skip("no python3 here")
	}
	if err := exec.Command("/usr/bin/python3", "-c", "1").Run(); err != nil {
		t.Skip("python3 here is a stub")
	}
	r := runPoc(context.Background(), map[string]any{
		"language": "python",
		"template": "import os, sys, urllib.request\n" +
			"b = urllib.request.urlopen(os.environ['POC_URL']).read()\n" +
			"sys.exit(0 if b == b'ok' else 1)\n",
		"url": liveServer(t)}, t.TempDir())
	if r.ExitCode != PocReproduced {
		t.Fatalf("python: %d %s", r.ExitCode, r.Output)
	}
}

func TestScriptPocPythonCrashIsUnknownNotFixed(t *testing.T) {
	if err := exec.Command("/usr/bin/python3", "-c", "1").Run(); err != nil {
		t.Skip("no usable python3 here")
	}
	r := runPoc(context.Background(), map[string]any{
		"language": "python", "template": "raise RuntimeError('boom')\n",
		"url": liveServer(t)}, t.TempDir())
	if r.ExitCode != PocUnknown {
		t.Fatalf("a crashed script read as %d, want could-not-test: %s", r.ExitCode, r.Output)
	}
	r = runPoc(context.Background(), map[string]any{
		"language": "python", "template": "import sys; sys.exit(1)\n",
		"url": liveServer(t)}, t.TempDir())
	if r.ExitCode != PocFixed {
		t.Fatalf("explicit exit 1 read as %d", r.ExitCode)
	}
}
