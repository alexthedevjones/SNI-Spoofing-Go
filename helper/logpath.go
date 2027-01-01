package helper

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	helperLog     *log.Logger
	helperLogOnce sync.Once
)

func helperLogger() *log.Logger {
	helperLogOnce.Do(func() {
		path, err := logFilePath("helper.log")
		if err != nil {
			helperLog = log.New(os.Stderr, "helper: ", log.LstdFlags)
			return
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			helperLog = log.New(os.Stderr, "helper: ", log.LstdFlags)
			return
		}
		f, err := openLogFileSecure(path)
		if err != nil {
			helperLog = log.New(os.Stderr, "helper: ", log.LstdFlags)
			return
		}
		helperLog = log.New(f, "", log.LstdFlags)
	})
	return helperLog
}

func logHelper(format string, args ...any) {
	helperLogger().Printf(format, args...)
}

func logFilePath(name string) (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sni-spoofing-gui", name), nil
}

func LogFileHint() string {
	path, err := logFilePath("helper.log")
	if err != nil {
		return "helper.log in the app cache directory"
	}
	return path
}

func LogHelperStartup(listenAddr string, parentPID int, guiEvent string, args []string) {
	logHelper("starting helper pid=%d listen=%s gui-event=%q parent-pid=%d argv=%q",
		os.Getpid(), listenAddr, guiEvent, parentPID, redactArgv(args))
}

func redactArgv(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		if name, _, hasEq := strings.Cut(trimmed, "="); hasEq {
			if name == "token" || name == "token-file" {
				prefix := arg[:len(arg)-len(trimmed)]
				out[i] = prefix + name + "=[redacted]"
			}
			continue
		}
		if (trimmed == "token" || trimmed == "token-file") && i+1 < len(out) {
			out[i+1] = "[redacted]"
			i++
		}
	}
	return out
}

func LogHelperError(format string, args ...any) {
	logHelper(format, args...)
}
