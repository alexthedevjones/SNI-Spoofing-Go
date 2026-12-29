package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateFakeSNI(t *testing.T) {
	valid := []string{
		"example.com",
		"sub-1.example.co.uk, cloudflare.com",
		"localhost",
	}
	for _, s := range valid {
		if err := ValidateFakeSNI(s); err != nil {
			t.Fatalf("ValidateFakeSNI(%q) unexpected error: %v", s, err)
		}
	}
	invalid := []string{
		"",
		"   ",
		"example.com,",
		"https://example.com",
		"user@example.com",
		"bad host.com",
		"-leading.com",
		"trailing-.com",
		"example.com/path",
	}
	for _, s := range invalid {
		if err := ValidateFakeSNI(s); err == nil {
			t.Fatalf("ValidateFakeSNI(%q) expected error, got nil", s)
		}
	}
}

func TestLoadFileOptionsNewKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.ini")
	content := `
split-tls-record = true
fake-ttl = 6
fake-auto-ttl = 2
fake-bad-checksum = true
fake-bad-ts = true
fake-md5sig = true
fake-noack = true
fake-rst = true
fake-rst-repeat = 3
wrong-seq-offset = 4096
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := LoadFileOptions(path)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.SplitTLSRecord || opts.FakeTTL != 6 || opts.FakeAutoTTL != 2 || !opts.FakeBadChecksum || !opts.FakeBadTS || !opts.FakeMD5Sig || !opts.FakeNoAck || !opts.FakeRST || opts.FakeRSTRepeat != 3 || opts.WrongSeqOffset != 4096 {
		t.Fatalf("parsed opts mismatch: %+v", opts)
	}
}
