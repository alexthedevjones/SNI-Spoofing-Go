// Package config holds runtime settings built from CLI flags and config files.
package config

// Config is the proxy and injection settings for one run.
type Config struct {
	ListenHost      string
	ListenPort      int
	ConnectIP       string   // first IPv4 for upstream dial (same as ConnectIPv4s[0] when host has multiple A records)
	ConnectIPv4s    []string // all distinct IPv4 addresses resolved or configured for -connect (order preserved)
	ConnectPort     int
	ExplicitMultiIP bool   // true when multiple IPs came from comma-separated -connect or -connect-file
	FakeSNI         string
	UTLSClientHello string // uTLS preset name; empty means default (HelloFirefox_Auto); "none" means legacy template
}
