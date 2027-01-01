package injection

import (
	"fmt"
	"net"
	"strings"

	"github.com/one-api/godivert/compile"
	"github.com/one-api/godivert/types"
)

// BuildConnectWinDivertFilter is the WinDivert filter for one upstream IPv4:port (dial target).
// Outbound: dst IP and dst port. Inbound from server: src IP and src port.
func BuildConnectWinDivertFilter(connectIP string, port uint16) (string, error) {
	return BuildConnectWinDivertFilterAny([]string{connectIP}, port)
}

// BuildConnectWinDivertFilterAny is the WinDivert filter for any configured upstream IPv4:port.
// Every IP is validated as IPv4 and deduplicated before formatting into the filter expression.
func BuildConnectWinDivertFilterAny(connectIPs []string, port uint16) (string, error) {
	if len(connectIPs) == 0 {
		return "false", nil
	}
	seen := make(map[string]struct{}, len(connectIPs))
	valid := make([]string, 0, len(connectIPs))
	for _, raw := range connectIPs {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil {
			return "", fmt.Errorf("invalid IPv4 address for WinDivert filter: %q", raw)
		}
		canon := ip.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		valid = append(valid, canon)
	}
	if len(valid) == 1 {
		ip := valid[0]
		return fmt.Sprintf(
			"tcp and ((outbound and ip.DstAddr == %s and tcp.DstPort == %d) or (inbound and ip.SrcAddr == %s and tcp.SrcPort == %d))",
			ip, port, ip, port,
		), nil
	}
	dstParts := make([]string, 0, len(valid))
	srcParts := make([]string, 0, len(valid))
	for _, ip := range valid {
		dstParts = append(dstParts, fmt.Sprintf("ip.DstAddr == %s", ip))
		srcParts = append(srcParts, fmt.Sprintf("ip.SrcAddr == %s", ip))
	}
	return fmt.Sprintf(
		"tcp and ((outbound and tcp.DstPort == %d and (%s)) or (inbound and tcp.SrcPort == %d and (%s)))",
		port, strings.Join(dstParts, " or "), port, strings.Join(srcParts, " or "),
	), nil
}

// ValidateWinDivertFilterExpr checks that a filter string compiles for the network layer.
func ValidateWinDivertFilterExpr(filter string) error {
	_, err := compile.CompileFilter(filter, types.LayerNetwork)
	return err
}
