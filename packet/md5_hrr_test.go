package packet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAppendTCPMD5Option(t *testing.T) {
	// 20B IPv4 + 32B TCP (with 12B options, e.g. NOP+NOP+Timestamp) + 4B payload
	raw := make([]byte, 56)
	raw[0] = 0x45
	binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	raw[8] = 64
	raw[9] = 6
	copy(raw[12:16], []byte{10, 0, 0, 2})
	copy(raw[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(raw[20:22], 40000)
	binary.BigEndian.PutUint16(raw[22:24], 443)
	raw[32] = 0x80 // 32-byte TCP header
	raw[33] = 0x10 // ACK
	raw[40], raw[41], raw[42], raw[43] = 1, 1, 8, 10
	copy(raw[52:56], []byte("test"))

	out, ok := AppendTCPMD5Option(raw)
	if !ok {
		t.Fatal("AppendTCPMD5Option returned false for 32-byte TCP header")
	}
	if len(out) != len(raw)+20 {
		t.Fatalf("len(out) = %d, want %d", len(out), len(raw)+20)
	}
	if got := int(out[32]>>4) * 4; got != 52 {
		t.Fatalf("TCP header len = %d, want 52", got)
	}
	if got := binary.BigEndian.Uint16(out[2:4]); int(got) != len(out) {
		t.Fatalf("IPv4 TotalLen = %d, want %d", got, len(out))
	}
	// New option starts at offset 20+32 = 52: NOP, NOP, Kind=19, Len=18, 16-byte digest
	if out[52] != 1 || out[53] != 1 || out[54] != 19 || out[55] != 18 {
		t.Fatalf("MD5 option header = %x, want 01011312", out[52:56])
	}
	if !bytes.Equal(out[72:76], []byte("test")) {
		t.Fatalf("payload shifted/corrupted: got %q, want %q", out[72:76], "test")
	}
	// Checksum recalculation succeeds on extended header.
	RecalculateIPv4AndTCPChecksums(out)
	if binary.BigEndian.Uint16(out[36:38]) == 0 {
		t.Fatal("TCP checksum should be populated after recalculation")
	}
	// Overflow guard: 52 + 20 = 72 > 60 must be rejected.
	if _, ok := AppendTCPMD5Option(out); ok {
		t.Fatal("AppendTCPMD5Option should fail when TCP header would exceed 60 bytes")
	}
}

func TestIsHelloRetryRequestAndReadTLSRecord(t *testing.T) {
	// Build a minimal HRR ServerHello record (5B record hdr + 4B hs hdr + 2B ver + 32B magic random + 4B tail).
	hrr := make([]byte, 47)
	hrr[0] = 22
	hrr[1], hrr[2] = 0x03, 0x03
	binary.BigEndian.PutUint16(hrr[3:5], 42)
	hrr[5] = 2 // ServerHello
	hrr[8] = 38
	hrr[9], hrr[10] = 0x03, 0x03
	copy(hrr[11:43], tlsHelloRetryRequestRandom[:])

	if !IsHelloRetryRequest(hrr) {
		t.Fatal("IsHelloRetryRequest = false for valid HRR")
	}
	if !IsHelloRetryRequest(hrr[:43]) {
		t.Fatal("IsHelloRetryRequest = false for exact 43-byte HRR prefix")
	}
	if IsHelloRetryRequest(hrr[:42]) {
		t.Fatal("IsHelloRetryRequest = true for truncated 42-byte prefix")
	}

	normalSH := append([]byte(nil), hrr...)
	normalSH[11] ^= 0xff
	if IsHelloRetryRequest(normalSH) {
		t.Fatal("IsHelloRetryRequest = true for normal ServerHello")
	}

	// ReadTLSRecord accepts ChangeCipherSpec (20) and Alert (21) as well as Handshake (22).
	ccs := []byte{20, 0x03, 0x03, 0x00, 0x01, 0x01}
	alert := []byte{21, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
	var stream bytes.Buffer
	stream.Write(ccs)
	stream.Write(alert)

	got1, err := ReadTLSRecord(&stream)
	if err != nil || !bytes.Equal(got1, ccs) {
		t.Fatalf("ReadTLSRecord(CCS) = (%x, %v), want %x", got1, err, ccs)
	}
	got2, err := ReadTLSRecord(&stream)
	if err != nil || !bytes.Equal(got2, alert) {
		t.Fatalf("ReadTLSRecord(Alert) = (%x, %v), want %x", got2, err, alert)
	}
	if _, err := ReadTLSRecord(bytes.NewReader([]byte{99, 0x03, 0x03, 0x00, 0x01, 0x00})); err == nil {
		t.Fatal("ReadTLSRecord should reject invalid content type 99")
	}
}

func TestAppendTCPMD5Option_SanitizesEOOL(t *testing.T) {
	// 20B IPv4 + 24B TCP (4B options: EOOL + 3 zero padding bytes)
	raw := make([]byte, 44)
	raw[0] = 0x45
	binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	raw[8] = 64
	raw[9] = 6
	raw[32] = 0x60 // 24-byte TCP header
	raw[33] = 0x10
	// raw[40:44] are all 0x00 (EOOL + padding)

	out, ok := AppendTCPMD5Option(raw)
	if !ok {
		t.Fatal("AppendTCPMD5Option failed on 24-byte TCP header with EOOL")
	}
	for i := 40; i < 44; i++ {
		if out[i] != 1 {
			t.Fatalf("expected EOOL/padding byte at %d to become NOP(1), got %d", i, out[i])
		}
	}
	if out[44] != 1 || out[45] != 1 || out[46] != 19 || out[47] != 18 {
		t.Fatalf("MD5 option header = %x, want 01011312", out[44:48])
	}
}
