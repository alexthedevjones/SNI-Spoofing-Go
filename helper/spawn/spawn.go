package spawn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Elevated starts exe with args using platform elevation (UAC / sudo / pkexec).
func Elevated(ctx context.Context, exe string, args ...string) error {
	if err := elevated(ctx, exe, args...); err != nil {
		return fmt.Errorf("start elevated helper: %w", err)
	}
	return nil
}

// SelfExe returns the path to the running binary.
func SelfExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// quoteWindowsArg quotes s according to Windows CommandLineToArgvW rules,
// properly doubling backslashes immediately preceding a quote or the closing quote.
func quoteWindowsArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\v\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			for j := 0; j < slashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			slashes = 0
		default:
			for j := 0; j < slashes; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte(s[i])
		}
	}
	for j := 0; j < slashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

func joinWindowsArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = quoteWindowsArg(a)
	}
	return strings.Join(out, " ")
}
