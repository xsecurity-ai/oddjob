package tasks

import (
	"context"
	"testing"
)

func TestLegacyTemplateIsNeverRunAndNeverFixed(t *testing.T) {
	for _, lang := range []string{"", "nuclei"} {
		r := runPoc(context.Background(), map[string]any{
			"language": lang, "url": "https://app.acme.example/",
			"template": "id: x\ninfo: {name: x}\nhttp: []\n"}, t.TempDir())
		if r.ExitCode != PocUnknown || r.Status != "done" {
			t.Fatalf("language %q: %d %s", lang, r.ExitCode, r.Output)
		}
		if why, _ := scriptVerdict(t, r)["why"].(string); why == "" {
			t.Fatal("no reason given")
		}
	}
}

func TestScriptPocRefusesWithNothingToRun(t *testing.T) {
	for _, args := range []map[string]any{
		{"language": "bash", "url": "https://app.acme.example/"},
		{"language": "bash", "template": "exit 0"},
	} {
		if r := runPoc(context.Background(), args, t.TempDir()); r.Status != "failed" {
			t.Errorf("%v: %s", args, r.Status)
		}
	}
}

func TestScriptPocCredentialNotReleasedCannotTest(t *testing.T) {
	old := TaskSecret
	t.Cleanup(func() { TaskSecret = old })
	args := map[string]any{"language": "bash", "template": "exit 1",
		"url": liveServer(t), "needs_secret": true}
	for _, fetch := range []func(context.Context, int64) (string, error){
		nil,
		func(context.Context, int64) (string, error) { return "", context.Canceled },
	} {
		TaskSecret = fetch
		if r := runPoc(context.Background(), args, t.TempDir()); r.ExitCode != PocUnknown {
			t.Errorf("exit %d, want could-not-test: %s", r.ExitCode, r.Output)
		}
	}
}
