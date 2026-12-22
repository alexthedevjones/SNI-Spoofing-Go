//go:build linux

package injection

import (
	"encoding/binary"
	"testing"
	"time"

	"sni-spoofing-go/packet"
)

func TestRouteTableValidation(t *testing.T) {
	cases := []struct {
		out  string
		want string
	}{
		{"1.1.1.1 via 10.0.0.1 dev eth0 table 51820", "51820"},
		{"1.1.1.1 via 10.0.0.1 dev eth0 table wg_vpn.1", "wg_vpn.1"},
		{"1.1.1.1 via 10.0.0.1 dev eth0", "main"},
		{"1.1.1.1 via 10.0.0.1 dev eth0 table -badflag", "main"},
		{"1.1.1.1 via 10.0.0.1 dev eth0 table evil;cmd", "main"},
	}
	for _, tc := range cases {
		if got := routeTableFromRouteGet(tc.out); got != tc.want {
			t.Fatalf("routeTableFromRouteGet(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func TestBuildPassiveHostFilterMultiIP(t *testing.T) {
	filter, err := buildPassiveHostFilter([]string{"1.1.1.1", "1.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	last := filter[len(filter)-1]
	if last.Code != 0x06 || last.K != passiveSnapLen {
		t.Fatalf("accept instruction = %+v, want Ret %d", last, passiveSnapLen)
	}
	if _, err := buildPassiveHostFilter([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for non-IPv4 host")
	}
}

func TestResolveFakeTTL(t *testing.T) {
	if got := resolveFakeTTL(5, 0, 56); got != 5 {
		t.Fatalf("fixed TTL = %d, want 5", got)
	}
	// synAckTTL=54 -> init=64 -> hops=10 -> autoDelta=2 -> ttl=8
	if got := resolveFakeTTL(0, 2, 54); got != 8 {
		t.Fatalf("auto TTL = %d, want 8", got)
	}
	// synAckTTL=118 -> init=128 -> hops=10 -> autoDelta=3 -> ttl=7
	if got := resolveFakeTTL(0, 3, 118); got != 7 {
		t.Fatalf("auto TTL (128) = %d, want 7", got)
	}
	// clamp to >= 1
	if got := resolveFakeTTL(0, 20, 62); got != 1 {
		t.Fatalf("clamped auto TTL = %d, want 1", got)
	}
}

func TestInjectWrongSeqDecoyOptionsAndNoFragmentDelay(t *testing.T) {
	tpl := make([]byte, 52) // 20B IPv4 + 32B TCP (with TS option)
	tpl[0] = 0x45
	binary.BigEndian.PutUint16(tpl[2:4], 52)
	binary.BigEndian.PutUint16(tpl[4:6], 100) // baseIdent=100
	tpl[8] = 64
	tpl[9] = 6
	copy(tpl[12:16], []byte{10, 0, 0, 2})
	copy(tpl[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(tpl[20:22], 40000)
	binary.BigEndian.PutUint16(tpl[22:24], 443)
	tpl[32] = 0x80 // 32-byte TCP header
	tpl[33] = 0x10 // ACK
	tpl[40], tpl[41], tpl[42], tpl[43] = 1, 1, 8, 10
	binary.BigEndian.PutUint32(tpl[44:48], 900_000)

	payload := make([]byte, 2000) // forces 2 MSS segments
	conn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, payload, "wrong_seq", nil, 2, 0, 5*time.Second)
	conn.SynSeq = 10_000
	conn.SynAckTTL = 54
	conn.FakeAutoTTL = 2
	conn.FakeBadTS = true
	conn.FakeBadChecksum = true
	conn.WrongSeqOffset = 123

	var sent [][]byte
	var identCounter uint16
	start := time.Now()
	for i := 0; i < 2; i++ {
		if err := injectWrongSeqClientHello(1500, tpl, conn, &identCounter, nil, func(pkt []byte) error {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			sent = append(sent, cp)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("fake injection slept on FragmentDelay (elapsed=%v)", elapsed)
	}
	if len(sent) != 4 {
		t.Fatalf("expected 4 segments across 2 repeats, got %d", len(sent))
	}
	// Check unique IPv4 IDs across repeats
	ids := map[uint16]bool{}
	for _, p := range sent {
		id := packet.IPv4Ident(p)
		if ids[id] {
			t.Fatalf("duplicate IPv4 ID %d across segments/repeats", id)
		}
		ids[id] = true
		if packet.IPv4TTL(p) != 8 {
			t.Fatalf("TTL = %d, want 8", packet.IPv4TTL(p))
		}
		if gotTS := binary.BigEndian.Uint32(p[44:48]); gotTS != 300_000 {
			t.Fatalf("TSval = %d, want 300000", gotTS)
		}
	}
	wantBaseSeq := uint32(10_000+1-2000-123) & 0xffffffff
	if got := packet.TCPSeqNum(sent[0]); got != wantBaseSeq {
		t.Fatalf("first segment seq = %d, want %d", got, wantBaseSeq)
	}
}

func BenchmarkLookupConnQuad(b *testing.B) {
	f := &FakeTcpInjector{}
	conn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 45678, 443, []byte("x"), "wrong_seq", nil, 1, 0, 0)
	f.RegisterConn(conn)
	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{1, 1, 1, 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, out, ok := f.lookupConnQuad(src, 45678, dst, 443)
		if !ok || !out || c != conn {
			b.Fatal("lookup failed")
		}
	}
}
