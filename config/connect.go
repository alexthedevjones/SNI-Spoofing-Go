package config

import (
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"

	"sni-spoofing-go/network"
)

// ValidateFakeSNI validates a single or comma-separated list of DNS hostnames per RFC 1123.
func ValidateFakeSNI(raw string) error {
	parts := strings.Split(raw, ",")
	validCount := 0
	for _, part := range parts {
		h := strings.TrimSpace(part)
		if h == "" {
			return fmt.Errorf("empty hostname in fake SNI %q", raw)
		}
		if err := validateDNSHostname(h); err != nil {
			return fmt.Errorf("invalid fake SNI %q: %w", h, err)
		}
		validCount++
	}
	if validCount == 0 {
		return fmt.Errorf("fake SNI must not be empty")
	}
	return nil
}

func validateDNSHostname(h string) error {
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return fmt.Errorf("hostname length must be 1..253")
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, " \t\r\n/@?#\\") {
		return fmt.Errorf("hostname contains disallowed characters")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid label %q", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("label %q must not start or end with '-'", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("label %q contains invalid byte %q", label, c)
			}
		}
	}
	return nil
}

func ConnectFromCLI(listenAddr, connectAddr, fakeSNIOverride string) (*Config, error) {
	return connectFromCLI(listenAddr, connectAddr, fakeSNIOverride, false)
}

func ConnectFromCLIAllowListenPortZero(listenAddr, connectAddr, fakeSNIOverride string) (*Config, error) {
	return connectFromCLI(listenAddr, connectAddr, fakeSNIOverride, true)
}

func connectFromCLI(listenAddr, connectAddr, fakeSNIOverride string, allowListenPortZero bool) (*Config, error) {
	listenHost, listenPortStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: %w", listenAddr, err)
	}
	listenPort, err := strconv.Atoi(listenPortStr)
	minListenPort := 1
	if allowListenPortZero {
		minListenPort = 0
	}
	if err != nil || listenPort < minListenPort || listenPort > 65535 {
		return nil, fmt.Errorf("invalid listen port in %q", listenAddr)
	}
	connectHost, connectPortStr, err := net.SplitHostPort(connectAddr)
	if err != nil {
		return nil, fmt.Errorf("connect address %q: %w", connectAddr, err)
	}
	connectPort, err := strconv.Atoi(connectPortStr)
	if err != nil || connectPort < 1 || connectPort > 65535 {
		return nil, fmt.Errorf("invalid connect port in %q", connectAddr)
	}
	if listenHost != "" && !network.IsIPv4(listenHost) {
		return nil, fmt.Errorf("listen host must be IPv4 or empty, got %q", listenHost)
	}

	connectHost = strings.TrimSpace(connectHost)
	fakeSNIOverride = strings.TrimSpace(fakeSNIOverride)
	if fakeSNIOverride != "" {
		if err := ValidateFakeSNI(fakeSNIOverride); err != nil {
			return nil, err
		}
	}

	cfg := &Config{
		ListenHost:  listenHost,
		ListenPort:  listenPort,
		ConnectPort: connectPort,
	}

	if network.IsIPv4(connectHost) {
		cfg.ConnectIP = connectHost
		cfg.ConnectIPv4s = []string{connectHost}
		if fakeSNIOverride != "" {
			cfg.FakeSNI = fakeSNIOverride
		} else {
			return nil, fmt.Errorf("with -connect <IPv4>:port, set -fake-sni (no hostname to derive SNI from)")
		}
		return cfg, nil
	}

	ips, err := net.LookupIP(connectHost)
	if err != nil {
		return nil, fmt.Errorf("resolve connect host %q: %w", connectHost, err)
	}
	seen := make(map[string]struct{})
	var ip4s []string
	var ignoredIPv6 int
	for _, ip := range ips {
		v := ip.To4()
		if v == nil {
			ignoredIPv6++
			continue
		}
		s := v.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		ip4s = append(ip4s, s)
	}
	if len(ip4s) == 0 {
		return nil, fmt.Errorf("no IPv4 address for connect host %q", connectHost)
	}
	if ignoredIPv6 > 0 {
		log.Printf("warn: ignored %d IPv6 (AAAA) record(s) for %s (IPv4 only)", ignoredIPv6, connectHost)
	}
	cfg.ConnectIP = ip4s[0]
	cfg.ConnectIPv4s = ip4s
	if fakeSNIOverride != "" {
		cfg.FakeSNI = fakeSNIOverride
	} else {
		if err := ValidateFakeSNI(connectHost); err != nil {
			return nil, err
		}
		cfg.FakeSNI = connectHost
	}
	return cfg, nil
}
