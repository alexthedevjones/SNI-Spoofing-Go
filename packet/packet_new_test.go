package packet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func makeTestIPv4TCPPacket(tsVal uint32, payload []byte) []byte {
	ipHdrLen := 20
	tcpHdrLen := 32 // 20B base + 12B options (NOP, NOP, TS(10))
	total := ipHdrLen + tcpHdrLen + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], []byte{10, 0, 0, 1})
	copy(pkt[16:20], []byte{1, 1, 1, 1})

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = byte((tcpHdrLen / 4) << 4)
	tcp[13] = 0x10 // ACK
	// Options: NOP, NOP, Kind=8, Len=10, TSval, TSecr
	tcp[20] = 1
	tcp[21] = 1
	tcp[22] = 8
	tcp[23] = 10
	binary.BigEndian.PutUint32(tcp[24:28], tsVal)
	binary.BigEndian.PutUint32(tcp[28:32], 12345)
	copy(pkt[52:], payload)
	RecalculateIPv4AndTCPChecksums(pkt)
	return pkt
}

func TestIPv4Keys(t *testing.T) {
	pkt := makeTestIPv4TCPPacket(1000, nil)
	src, ok := IPv4SrcKey(pkt)
	if !ok || src != [4]byte{10, 0, 0, 1} {
		t.Fatalf("IPv4SrcKey = %v, %v", src, ok)
	}
	dst, ok := IPv4DstKey(pkt)
	if !ok || dst != [4]byte{1, 1, 1, 1} {
		t.Fatalf("IPv4DstKey = %v, %v", dst, ok)
	}
	k, ok := IPv4KeyFromString("198.51.100.7")
	if !ok || k != [4]byte{198, 51, 100, 7} {
		t.Fatalf("IPv4KeyFromString = %v, %v", k, ok)
	}
}

func TestCorruptTCPTimestampAndChecksum(t *testing.T) {
	pkt := makeTestIPv4TCPPacket(1_000_000, []byte("hello"))
	if !CorruptTCPTimestamp(pkt, 600_000) {
		t.Fatal("expected CorruptTCPTimestamp to find TS option")
	}
	gotTS := binary.BigEndian.Uint32(pkt[44:48])
	if gotTS != 400_000 {
		t.Fatalf("TSval = %d, want 400000", gotTS)
	}

	RecalculateIPv4AndTCPChecksums(pkt)
	origSum := binary.BigEndian.Uint16(pkt[36:38])
	CorruptTCPChecksum(pkt)
	corruptSum := binary.BigEndian.Uint16(pkt[36:38])
	if corruptSum != ^origSum {
		t.Fatalf("corrupt checksum = 0x%04x, want 0x%04x", corruptSum, ^origSum)
	}
}

func TestTCPPayloadBounds(t *testing.T) {
	if got := TCPPayload([]byte{0x45, 0x00}); got != nil {
		t.Fatalf("expected nil for short packet, got %d bytes", len(got))
	}
	pkt := makeTestIPv4TCPPacket(1, nil)
	huge := make([]byte, 65536)
	if got := SetTCPPayload(pkt, huge); got != nil {
		t.Fatalf("expected nil for >65535 packet, got %d bytes", len(got))
	}
}

func TestSplitTLSRecordAndRandomSNI(t *testing.T) {
	rec, err := BuildLegacyClientHelloRecord("blocked.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if rec[1] != 0x03 || rec[2] != 0x01 {
		t.Fatalf("legacy record version = %02x%02x, want 0301", rec[1], rec[2])
	}

	// TLS record-layer split: 3 well-sized records, no 1-byte records.
	recs, ok := SplitTLSRecord(rec, 3, true)
	if !ok || len(recs) != 3 {
		t.Fatalf("SplitTLSRecord returned ok=%v len=%d, want 3", ok, len(recs))
	}
	var reassembledBody []byte
	for i, r := range recs {
		if len(r) < 7 || r[0] != 22 || r[1] != rec[1] || r[2] != rec[2] {
			t.Fatalf("record %d invalid header or 1-byte body: len=%d hdr=%x", i, len(r), r[:min(len(r), 5)])
		}
		n := int(binary.BigEndian.Uint16(r[3:5]))
		if n != len(r)-5 {
			t.Fatalf("record %d length mismatch: hdr=%d actual=%d", i, n, len(r)-5)
		}
		if bytes.Contains(r, []byte("blocked.example.com")) {
			t.Fatalf("record %d still contains full SNI", i)
		}
		reassembledBody = append(reassembledBody, r[5:]...)
	}
	if !bytes.Equal(reassembledBody, rec[5:]) {
		t.Fatal("reassembled TLS record bodies do not match original ClientHello")
	}

	// Randomized TCP SNI fragmentation
	frags := SplitClientHelloRecordRandom(rec, 4)
	if len(frags) < 3 {
		t.Fatalf("expected >= 3 fragments, got %d", len(frags))
	}
	var joined []byte
	for _, f := range frags {
		joined = append(joined, f...)
	}
	if !bytes.Equal(joined, rec) {
		t.Fatal("reassembled random fragments do not match original record")
	}
}
