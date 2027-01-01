package helper

import (
	"testing"
)

func TestRedactArgv(t *testing.T) {
	in := []string{"exe", "-helper", "-listen", "127.0.0.1:1", "-token", "secret", "-parent-pid", "99"}
	got := redactArgv(in)
	if got[5] != "[redacted]" {
		t.Fatalf("token not redacted: %q", got[5])
	}
	if got[4] != "-token" {
		t.Fatalf("expected -token flag preserved, got %q", got[4])
	}
}

func TestRedactArgvVariants(t *testing.T) {
	in := []string{
		"exe",
		"-token", "s1",
		"--token", "s2",
		"-token=s3",
		"--token=s4",
		"-token-file", "/tmp/a",
		"--token-file", "/tmp/b",
		"-token-file=/tmp/c",
		"--token-file=/tmp/d",
		"-listen", "127.0.0.1:1234",
	}
	got := redactArgv(in)
	want := []string{
		"exe",
		"-token", "[redacted]",
		"--token", "[redacted]",
		"-token=[redacted]",
		"--token=[redacted]",
		"-token-file", "[redacted]",
		"--token-file", "[redacted]",
		"-token-file=[redacted]",
		"--token-file=[redacted]",
		"-listen", "127.0.0.1:1234",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("arg[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
