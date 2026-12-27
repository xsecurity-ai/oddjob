//go:build windows

package tasks

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Windows Ghosts run a person-approved script as the agent's own user and
// refuse unattended ones: there is no sandbox here.

func sandboxUnavailable(context.Context) string { return "not Linux" }

// Sandbox -> never on Windows.
func Sandbox(context.Context) (string, bool) { return "", false }

type sandbox struct{}

func newSandbox(_ context.Context, _, _ string, caged bool) (*sandbox, error) {
	if caged {
		return nil, errors.New("no sandbox on Windows")
	}
	return &sandbox{}, nil
}

func (*sandbox) kill()          {}
func (*sandbox) close()         {}
func (*sandbox) discard(string) {}

func (*sandbox) prepare(_ context.Context, name, script string) (string, string, string, error) {
	dir, err := os.MkdirTemp("", "ghost-poc-")
	if err != nil {
		return "", "", "", err
	}
	path, home := filepath.Join(dir, name), filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return "", "", "", err
	}
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		return "", "", "", err
	}
	return dir, path, home, nil
}

func (*sandbox) command(ctx context.Context, _ time.Duration, prog string,
	argv []string) *exec.Cmd {
	return exec.CommandContext(ctx, prog, argv...) // #nosec G204 -- approved proof
}

func (b *sandbox) guardScript(context.Context, string) (string, error) {
	return "", errors.New("no sandbox on Windows")
}

func (b *sandbox) blocked() string { return "" }
