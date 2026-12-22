//go:build linux || windows

package injection

import (
	"testing"

	"sni-spoofing-go/packet"
)

func TestAckAcceptsPostFakeInboundWraparound(t *testing.T) {
	const fakeLen = 8
	synSeq := int64(0xfffffffc)

	if !ackAcceptsPostFakeInbound(0xfffffffd, synSeq, fakeLen) {
		t.Fatalf("expected duplicate ACK before wrap to be accepted")
	}
	if !ackAcceptsPostFakeInbound(0x00000003, synSeq, fakeLen) {
		t.Fatalf("expected ACK after wrap to be accepted")
	}
	if ackAcceptsPostFakeInbound(0x00000006, synSeq, fakeLen) {
		t.Fatalf("expected ACK outside wrapped fake window to be rejected")
	}
}

func TestPostFakeInboundPermissiveOK_RejectsFIN(t *testing.T) {
	if !postFakeInboundPermissiveOK(packet.TCPFlags{ACK: true}) {
		t.Fatal("expected plain ACK to be accepted")
	}
	if postFakeInboundPermissiveOK(packet.TCPFlags{ACK: true, FIN: true}) {
		t.Fatal("expected FIN|ACK to be rejected")
	}
}
