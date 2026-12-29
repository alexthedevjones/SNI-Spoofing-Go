//go:build linux || windows || darwin

package injection

import (
	"testing"

	"sni-spoofing-go/packet"
)

func TestPostFakeInboundPermissiveOK_RejectsFIN(t *testing.T) {
	if !postFakeInboundPermissiveOK(packet.TCPFlags{ACK: true}) {
		t.Fatal("expected plain ACK to be accepted")
	}
	if postFakeInboundPermissiveOK(packet.TCPFlags{ACK: true, FIN: true}) {
		t.Fatal("expected FIN|ACK to be rejected")
	}
}
