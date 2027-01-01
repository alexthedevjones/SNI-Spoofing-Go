package injection

import (
	"fmt"
	"testing"
)

func TestValidateWinDivertFilterExpr_tcp(t *testing.T) {
	if err := ValidateWinDivertFilterExpr("tcp"); err != nil {
		t.Fatal(err)
	}
}

// Regression: local godivert had makeVar() binary-search table out of order, so tcp.SrcPort failed to compile.
func TestValidateWinDivertFilterExpr_tcpSrcPort(t *testing.T) {
	if err := ValidateWinDivertFilterExpr("tcp and tcp.SrcPort == 443"); err != nil {
		t.Fatal(err)
	}
}

func TestBuildConnectWinDivertFilter_Compiles(t *testing.T) {
	f, err := BuildConnectWinDivertFilter("104.19.229.21", 443)
	if err != nil {
		t.Fatalf("BuildConnectWinDivertFilter: %v", err)
	}
	const want = "tcp and ((outbound and ip.DstAddr == 104.19.229.21 and tcp.DstPort == 443) or (inbound and ip.SrcAddr == 104.19.229.21 and tcp.SrcPort == 443))"
	if f != want {
		t.Fatalf("filter string\ngot  %q\nwant %q", f, want)
	}
	if err := ValidateWinDivertFilterExpr(f); err != nil {
		t.Fatalf("filter %q: %v", f, err)
	}
}

func TestBuildConnectWinDivertFilterAny_Compiles(t *testing.T) {
	f, err := BuildConnectWinDivertFilterAny([]string{"104.19.229.21", "104.19.230.21"}, 443)
	if err != nil {
		t.Fatalf("BuildConnectWinDivertFilterAny: %v", err)
	}
	const want = "tcp and ((outbound and tcp.DstPort == 443 and (ip.DstAddr == 104.19.229.21 or ip.DstAddr == 104.19.230.21)) or (inbound and tcp.SrcPort == 443 and (ip.SrcAddr == 104.19.229.21 or ip.SrcAddr == 104.19.230.21)))"
	if f != want {
		t.Fatalf("filter string\ngot  %q\nwant %q", f, want)
	}
	if err := ValidateWinDivertFilterExpr(f); err != nil {
		t.Fatalf("filter %q: %v", f, err)
	}
}

func TestBuildConnectWinDivertFilterAny_20IPsCompiles(t *testing.T) {
	ips := make([]string, 0, 20)
	for i := 1; i <= 20; i++ {
		ips = append(ips, fmt.Sprintf("104.27.195.%d", i))
	}
	f, err := BuildConnectWinDivertFilterAny(ips, 443)
	if err != nil {
		t.Fatalf("BuildConnectWinDivertFilterAny: %v", err)
	}
	if err := ValidateWinDivertFilterExpr(f); err != nil {
		t.Fatalf("20-IP WinDivert filter failed to compile: %v", err)
	}
}

func TestBuildConnectWinDivertFilterAny_RejectsInvalidAndInjection(t *testing.T) {
	for _, bad := range []string{"1.1.1.1 or true", "", "::1", "example.com"} {
		if _, err := BuildConnectWinDivertFilterAny([]string{bad}, 443); err == nil {
			t.Fatalf("expected error for invalid IP %q, got nil", bad)
		}
	}
	f, err := BuildConnectWinDivertFilterAny([]string{" 104.19.229.21 ", "104.19.229.21"}, 443)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateWinDivertFilterExpr(f); err != nil {
		t.Fatalf("deduplicated filter failed to compile: %v", err)
	}
}
