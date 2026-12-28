package config

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"sni-spoofing-go/network"
)

// MaxConnectPoolIPs caps how many distinct upstream IPv4s are loaded into the
// OS packet injector (iptables / WinDivert / BPF) at startup.
const MaxConnectPoolIPs = 20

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

// ValidateSingleHostname validates a single RFC 1123 DNS hostname (no commas).
func ValidateSingleHostname(h string) error {
	return validateDNSHostname(strings.TrimSpace(h))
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

// ConnectFromFile builds a Config from an IP list file (one IPv4 or IPv4:port per line,
// compatible with cf_ip_scan.py --save). defaultPort is used when lines omit a port
// (defaults to 443 if <= 0).
func ConnectFromFile(listenAddr, filePath string, defaultPort int, fakeSNI string, allowListenPortZero bool) (*Config, error) {
	ips, filePort, err := LoadConnectIPsFromFile(filePath)
	if err != nil {
		return nil, err
	}
	port := defaultPort
	if filePort > 0 {
		if defaultPort > 0 && defaultPort != filePort {
			return nil, fmt.Errorf("connect-port %d conflicts with port %d in %s", defaultPort, filePort, filePath)
		}
		port = filePort
	}
	if port <= 0 {
		port = 443
	}
	return ConnectFromIPs(listenAddr, ips, port, fakeSNI, allowListenPortZero)
}

// ConnectFromIPs builds a Config from an explicit list of IPv4 addresses.
func ConnectFromIPs(listenAddr string, ips []string, connectPort int, fakeSNI string, allowListenPortZero bool) (*Config, error) {
	listenHost, listenPort, err := parseListenAddr(listenAddr, allowListenPortZero)
	if err != nil {
		return nil, err
	}
	if connectPort < 1 || connectPort > 65535 {
		return nil, fmt.Errorf("invalid connect port %d", connectPort)
	}
	fakeSNI = strings.TrimSpace(fakeSNI)
	if fakeSNI == "" {
		return nil, fmt.Errorf("with IPv4 connect targets, set -fake-sni (no hostname to derive SNI from)")
	}
	if err := ValidateFakeSNI(fakeSNI); err != nil {
		return nil, err
	}
	cleanIPs, err := normalizeIPv4Pool(ips)
	if err != nil {
		return nil, err
	}
	return &Config{
		ListenHost:      listenHost,
		ListenPort:      listenPort,
		ConnectIP:       cleanIPs[0],
		ConnectIPv4s:    cleanIPs,
		ConnectPort:     connectPort,
		ExplicitMultiIP: len(cleanIPs) > 1,
		FakeSNI:         fakeSNI,
	}, nil
}

// LoadConnectIPsFromFile reads IPv4 addresses (bare IP or ip:port) one per line,
// ignoring blank lines and '#' / ';' comments.
func LoadConnectIPsFromFile(path string) ([]string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open connect-file %q: %w", path, err)
	}
	defer f.Close()

	var ips []string
	var filePort int
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		rawLine := sc.Text()
		if lineNo == 1 {
			rawLine = strings.TrimPrefix(rawLine, "\uFEFF")
		}
		line := strings.TrimSpace(stripInlineComment(rawLine))
		if line == "" {
			continue
		}
		ipStr := line
		if strings.Contains(line, ":") {
			h, pStr, splitErr := net.SplitHostPort(line)
			if splitErr != nil {
				return nil, 0, fmt.Errorf("%s:%d: invalid entry %q: %w", path, lineNo, line, splitErr)
			}
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 1 || p > 65535 {
				return nil, 0, fmt.Errorf("%s:%d: invalid port in %q", path, lineNo, line)
			}
			if filePort > 0 && filePort != p {
				return nil, 0, fmt.Errorf("%s:%d: all entries must share one port (got %d and %d)", path, lineNo, filePort, p)
			}
			filePort = p
			ipStr = strings.TrimSpace(h)
		}
		if !network.IsIPv4(ipStr) {
			return nil, 0, fmt.Errorf("%s:%d: expected IPv4 address, got %q", path, lineNo, ipStr)
		}
		ips = append(ips, ipStr)
	}
	if err := sc.Err(); err != nil {
		return nil, 0, fmt.Errorf("read connect-file %q: %w", path, err)
	}
	if len(ips) == 0 {
		return nil, 0, fmt.Errorf("connect-file %q contains no IPv4 addresses", path)
	}
	return ips, filePort, nil
}

func parseListenAddr(listenAddr string, allowListenPortZero bool) (string, int, error) {
	listenHost, listenPortStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", 0, fmt.Errorf("listen address %q: %w", listenAddr, err)
	}
	listenPort, err := strconv.Atoi(listenPortStr)
	minListenPort := 1
	if allowListenPortZero {
		minListenPort = 0
	}
	if err != nil || listenPort < minListenPort || listenPort > 65535 {
		return "", 0, fmt.Errorf("invalid listen port in %q", listenAddr)
	}
	if listenHost != "" && !network.IsIPv4(listenHost) {
		return "", 0, fmt.Errorf("listen host must be IPv4 or empty, got %q", listenHost)
	}
	return listenHost, listenPort, nil
}

func normalizeIPv4Pool(ips []string) ([]string, error) {
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if !network.IsIPv4(ip) {
			return nil, fmt.Errorf("invalid IPv4 address %q", raw)
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid IPv4 addresses provided")
	}
	if len(out) > MaxConnectPoolIPs {
		log.Printf("warn: capping connect IP pool from %d to top %d IPs to keep OS packet filters fast", len(out), MaxConnectPoolIPs)
		out = out[:MaxConnectPoolIPs]
	}
	return out, nil
}

func parseMultiIPConnect(connectAddr string) ([]string, int, bool, error) {
	if !strings.Contains(connectAddr, ",") {
		return nil, 0, false, nil
	}
	parts := strings.Split(connectAddr, ",")
	var ips []string
	var port int
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			return nil, 0, true, fmt.Errorf("empty entry in connect address %q", connectAddr)
		}
		ipStr := item
		if strings.Contains(item, ":") {
			h, pStr, err := net.SplitHostPort(item)
			if err != nil {
				return nil, 0, true, fmt.Errorf("connect address %q: %w", connectAddr, err)
			}
			p, err := strconv.Atoi(pStr)
			if err != nil || p < 1 || p > 65535 {
				return nil, 0, true, fmt.Errorf("invalid connect port in %q", connectAddr)
			}
			if port > 0 && port != p {
				return nil, 0, true, fmt.Errorf("connect address %q: all IPs must share one port (got %d and %d)", connectAddr, port, p)
			}
			port = p
			ipStr = strings.TrimSpace(h)
		}
		if !network.IsIPv4(ipStr) {
			return nil, 0, true, fmt.Errorf("comma-separated -connect only supports IPv4 addresses, got %q", ipStr)
		}
		ips = append(ips, ipStr)
	}
	if port == 0 {
		return nil, 0, true, fmt.Errorf("connect address %q: missing port (e.g. ip1,ip2:443)", connectAddr)
	}
	return ips, port, true, nil
}

func connectFromCLI(listenAddr, connectAddr, fakeSNIOverride string, allowListenPortZero bool) (*Config, error) {
	if ips, port, isMulti, err := parseMultiIPConnect(connectAddr); isMulti {
		if err != nil {
			return nil, err
		}
		return ConnectFromIPs(listenAddr, ips, port, fakeSNIOverride, allowListenPortZero)
	}

	listenHost, listenPort, err := parseListenAddr(listenAddr, allowListenPortZero)
	if err != nil {
		return nil, err
	}
	connectHost, connectPortStr, err := net.SplitHostPort(connectAddr)
	if err != nil {
		return nil, fmt.Errorf("connect address %q: %w", connectAddr, err)
	}
	connectPort, err := strconv.Atoi(connectPortStr)
	if err != nil || connectPort < 1 || connectPort > 65535 {
		return nil, fmt.Errorf("invalid connect port in %q", connectAddr)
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
	if len(ip4s) > MaxConnectPoolIPs {
		ip4s = ip4s[:MaxConnectPoolIPs]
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
