package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConnectFromCLI_CommaSeparatedIPs(t *testing.T) {
	cfg, err := ConnectFromCLI("127.0.0.1:40443", "104.19.229.21, 104.27.195.12, 104.19.229.21:443", "hcaptcha.com")
	if err != nil {
		t.Fatalf("ConnectFromCLI failed: %v", err)
	}
	if !cfg.ExplicitMultiIP {
		t.Fatalf("expected ExplicitMultiIP=true")
	}
	if cfg.ConnectPort != 443 {
		t.Fatalf("expected port 443, got %d", cfg.ConnectPort)
	}
	if len(cfg.ConnectIPv4s) != 2 || cfg.ConnectIPv4s[0] != "104.19.229.21" || cfg.ConnectIPv4s[1] != "104.27.195.12" {
		t.Fatalf("unexpected ConnectIPv4s: %v", cfg.ConnectIPv4s)
	}
	if cfg.ConnectIP != "104.19.229.21" {
		t.Fatalf("unexpected ConnectIP: %q", cfg.ConnectIP)
	}
}

func TestConnectFromCLI_CommaSeparatedPortConflict(t *testing.T) {
	_, err := ConnectFromCLI("127.0.0.1:40443", "104.19.229.21:443,104.27.195.12:8443", "hcaptcha.com")
	if err == nil {
		t.Fatalf("expected error on conflicting ports")
	}
}

func TestConnectFromFile_AndPoolCapAndBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ips.txt")
	content := "\uFEFF# ranked output from cf_ip_scan.py\r\n\r\n"
	for i := 1; i <= MaxConnectPoolIPs+5; i++ {
		content += fmt.Sprintf("104.27.195.%d # score %d\r\n", i, 100-i)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write ips.txt: %v", err)
	}

	cfg, err := ConnectFromFile("127.0.0.1:40443", path, 0, "hcaptcha.com", false)
	if err != nil {
		t.Fatalf("ConnectFromFile failed: %v", err)
	}
	if cfg.ConnectPort != 443 {
		t.Fatalf("expected default port 443, got %d", cfg.ConnectPort)
	}
	if !cfg.ExplicitMultiIP {
		t.Fatalf("expected ExplicitMultiIP=true")
	}
	if len(cfg.ConnectIPv4s) != MaxConnectPoolIPs {
		t.Fatalf("expected pool capped at %d, got %d", MaxConnectPoolIPs, len(cfg.ConnectIPv4s))
	}
	if cfg.ConnectIPv4s[0] != "104.27.195.1" {
		t.Fatalf("expected first IP preserved, got %q", cfg.ConnectIPv4s[0])
	}
}

func TestValidateSingleHostname_RejectsCommaList(t *testing.T) {
	if err := ValidateSingleHostname("target.example.com"); err != nil {
		t.Fatalf("valid hostname rejected: %v", err)
	}
	if err := ValidateSingleHostname("a.example.com,b.example.com"); err == nil {
		t.Fatalf("expected comma-separated list to be rejected")
	}
}

func TestLoadFileOptions_AutoSwitchKeysAndBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.ini")
	ini := "\uFEFFlisten = 127.0.0.1:40443\r\n" +
		"connect-file = ips.txt\r\n" +
		"connect-port = 8443\r\n" +
		"fake-sni = hcaptcha.com\r\n" +
		"auto-switch = true\r\n" +
		"switch-probe-sni = target.example.com\r\n" +
		"switch-probe-interval = 45s\r\n" +
		"switch-max-latency = 1500ms\r\n"
	if err := os.WriteFile(path, []byte(ini), 0o600); err != nil {
		t.Fatalf("write ini: %v", err)
	}
	opts, err := LoadFileOptions(path)
	if err != nil {
		t.Fatalf("LoadFileOptions failed: %v", err)
	}
	if opts.ConnectFile != "ips.txt" || opts.ConnectPort != 8443 || !opts.AutoSwitch ||
		opts.SwitchProbeSNI != "target.example.com" ||
		opts.SwitchProbeInterval != 45*time.Second ||
		opts.SwitchMaxLatency != 1500*time.Millisecond {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
}
