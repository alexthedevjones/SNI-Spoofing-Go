//go:build linux

package spawn

import (
	"context"
	"os"
	"os/exec"
)

func resolveElevator(candidates []string, fallback string) string {
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(fallback); err == nil {
		return p
	}
	return ""
}

func elevated(ctx context.Context, exe string, args ...string) error {
	if p := resolveElevator([]string{"/usr/bin/pkexec", "/bin/pkexec"}, "pkexec"); p != "" {
		cmd := exec.CommandContext(ctx, p, append([]string{exe}, args...)...)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		return cmd.Start()
	}
	sudoPath := resolveElevator([]string{"/usr/bin/sudo", "/bin/sudo"}, "sudo")
	if sudoPath == "" {
		sudoPath = "sudo"
	}
	cmd := exec.CommandContext(ctx, sudoPath, append([]string{exe}, args...)...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Start()
}
