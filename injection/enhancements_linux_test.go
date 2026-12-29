//go:build linux

package injection

import (
	"bytes"
	"context"
	"encoding/binary"
	"syscall"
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

func evalClassicBPF(prog []syscall.SockFilter, pkt []byte) uint32 {
	var a, x uint32
	for pc := 0; pc < len(prog); {
		ins := prog[pc]
		switch ins.Code {
		case 0x28: // ldh [k]
			a = uint32(binary.BigEndian.Uint16(pkt[ins.K : ins.K+2]))
		case 0x30: // ldb [k]
			a = uint32(pkt[ins.K])
		case 0x20: // ldw [k]
			a = binary.BigEndian.Uint32(pkt[ins.K : ins.K+4])
		case 0xb1: // ldx 4*([k]&0xf)
			x = uint32(pkt[ins.K]&0x0f) * 4
		case 0x48: // ldh [x+k]
			off := x + ins.K
			a = uint32(binary.BigEndian.Uint16(pkt[off : off+2]))
		case 0x15: // jeq
			if a == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
			continue
		case 0x25: // jgt
			if a > ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
			continue
		case 0x06: // ret k
			return ins.K
		default:
			panic("unexpected BPF opcode")
		}
		pc++
	}
	return 0
}

func makeEthIPv4TCPFrame(ihl int, totalLen uint16, srcIP, dstIP [4]byte, srcPort, dstPort uint16) []byte {
	f := make([]byte, ethernetHeaderLen+ihl+20)
	f[12], f[13] = 0x08, 0x00
	f[14] = byte(0x40 | (ihl / 4))
	binary.BigEndian.PutUint16(f[16:18], totalLen)
	f[23] = 6
	copy(f[26:30], srcIP[:])
	copy(f[30:34], dstIP[:])
	binary.BigEndian.PutUint16(f[14+ihl:16+ihl], srcPort)
	binary.BigEndian.PutUint16(f[16+ihl:18+ihl], dstPort)
	return f
}

func TestBuildPassiveHostFilterMultiIP(t *testing.T) {
	filter, err := buildPassiveHostFilter([]string{"1.1.1.1", "1.0.0.1"}, 443)
	if err != nil {
		t.Fatal(err)
	}
	last := filter[len(filter)-1]
	if last.Code != 0x06 || last.K != passiveSnapLen {
		t.Fatalf("accept instruction = %+v, want Ret %d", last, passiveSnapLen)
	}
	if _, err := buildPassiveHostFilter([]string{"not-an-ip"}, 443); err == nil {
		t.Fatal("expected error for non-IPv4 host")
	}

	client := [4]byte{10, 0, 0, 2}
	h1 := [4]byte{1, 1, 1, 1}
	h2 := [4]byte{1, 0, 0, 1}
	other := [4]byte{8, 8, 8, 8}

	cases := []struct {
		name string
		frm  []byte
		want uint32
	}{
		{"outbound SYN", makeEthIPv4TCPFrame(20, 60, client, h1, 50000, 443), passiveSnapLen},
		{"inbound SYN-ACK second IP", makeEthIPv4TCPFrame(20, 60, h2, client, 443, 50000), passiveSnapLen},
		{"IPv4 options IHL=24", makeEthIPv4TCPFrame(24, 64, client, h1, 50000, 443), passiveSnapLen},
		{"bulk TLS data dropped", makeEthIPv4TCPFrame(20, 1500, h1, client, 443, 50000), 0},
		{"wrong port dropped", makeEthIPv4TCPFrame(20, 60, client, h1, 50000, 80), 0},
		{"wrong IP dropped", makeEthIPv4TCPFrame(20, 60, client, other, 50000, 443), 0},
	}
	for _, tc := range cases {
		if got := evalClassicBPF(filter, tc.frm); got != tc.want {
			t.Fatalf("%s: BPF returned %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestMarkFakeSentDecoyAndAckSemantics(t *testing.T) {
	// Plain wrong-seq waits for inbound server ACK.
	plain := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("x"), "wrong_seq", nil, 1, 0, 0)
	plain.MarkFakeSent()
	if !plain.FakeSent.Load() || !plain.IsMonitoring() {
		t.Fatal("plain wrong-seq should remain monitoring until server ACK")
	}
	select {
	case msg := <-plain.T2aChan:
		t.Fatalf("unexpected signal %q for plain wrong-seq", msg)
	default:
	}

	// FakeBadTS triggers RFC 7323 PAWS which still elicits a server duplicate ACK.
	badTS := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("x"), "wrong_seq", nil, 1, 0, 0)
	badTS.FakeBadTS = true
	badTS.MarkFakeSent()
	if !badTS.IsMonitoring() {
		t.Fatal("FakeBadTS alone should wait for server PAWS duplicate ACK")
	}

	// FakeAutoTTL without observed SynAckTTL keeps OS default TTL, so it must wait for server ACK.
	noSynAck := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("x"), "wrong_seq", nil, 1, 0, 0)
	noSynAck.FakeAutoTTL = 2
	noSynAck.MarkFakeSent()
	if !noSynAck.IsMonitoring() {
		t.Fatal("FakeAutoTTL with SynAckTTL=0 should wait for server ACK")
	}

	// Decoy invalidation that drops packets before the server (TTL, bad checksum) unblocks immediately.
	for _, mutate := range []func(*FakeInjectiveConnection){
		func(c *FakeInjectiveConnection) { c.FakeAutoTTL = 2; c.SynAckTTL = 54 },
		func(c *FakeInjectiveConnection) { c.FakeTTL = 5 },
		func(c *FakeInjectiveConnection) { c.FakeBadChecksum = true },
		func(c *FakeInjectiveConnection) { c.FakeMD5Sig = true },
		func(c *FakeInjectiveConnection) { c.FakeNoAck = true },
		func(c *FakeInjectiveConnection) { c.PostFakeAckObserved.Store(true) },
	} {
		c := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("x"), "wrong_seq", nil, 1, 0, 0)
		mutate(c)
		c.MarkFakeSent()
		if c.IsMonitoring() {
			t.Fatal("expected Monitor=false after MarkFakeSent")
		}
		select {
		case msg := <-c.T2aChan:
			if msg != "fake_data_ack_recv" {
				t.Fatalf("got %q, want fake_data_ack_recv", msg)
			}
		default:
			t.Fatal("expected immediate fake_data_ack_recv signal")
		}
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

func TestInjectWrongSeqFakeMD5Sig(t *testing.T) {
	tpl := make([]byte, 52) // 20B IPv4 + 32B TCP (with TS option)
	tpl[0] = 0x45
	binary.BigEndian.PutUint16(tpl[2:4], 52)
	tpl[8] = 64
	tpl[9] = 6
	copy(tpl[12:16], []byte{10, 0, 0, 2})
	copy(tpl[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(tpl[20:22], 40000)
	binary.BigEndian.PutUint16(tpl[22:24], 443)
	tpl[32] = 0x80 // 32-byte TCP header
	tpl[33] = 0x10 // ACK
	tpl[40], tpl[41], tpl[42], tpl[43] = 1, 1, 8, 10

	payload := make([]byte, 1500) // forces 2 MSS segments at 1500 MTU (MSS = 1500 - 20 - 52 = 1428)
	conn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, payload, "wrong_seq", nil, 1, 0, 0)
	conn.SynSeq = 10_000
	conn.FakeMD5Sig = true

	var sent [][]byte
	var identCounter uint16
	if err := injectWrongSeqClientHello(1500, tpl, conn, &identCounter, nil, func(pkt []byte) error {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		sent = append(sent, cp)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 {
		t.Fatalf("expected 2 segments, got %d", len(sent))
	}
	for i, p := range sent {
		if len(p) > 1500 {
			t.Fatalf("segment %d exceeds 1500 MTU: len=%d", i, len(p))
		}
		if tcpHdrLen := int(p[32]>>4) * 4; tcpHdrLen != 52 {
			t.Fatalf("segment %d TCP header len = %d, want 52", i, tcpHdrLen)
		}
		if p[52] != 1 || p[53] != 1 || p[54] != 19 || p[55] != 18 {
			t.Fatalf("segment %d missing MD5 option header: %x", i, p[52:56])
		}
	}
	if bytes.Equal(sent[0][56:72], sent[1][56:72]) {
		t.Fatal("expected distinct random MD5 digests per MSS segment")
	}

	// Overflow template (44-byte TCP header -> 64 > 60) sets MD5SigSkipped and restores ACK wait.
	bigTpl := make([]byte, 64)
	bigTpl[0] = 0x45
	binary.BigEndian.PutUint16(bigTpl[2:4], 64)
	bigTpl[8] = 64
	bigTpl[9] = 6
	bigTpl[32] = 0xb0 // 44-byte TCP header
	bigTpl[33] = 0x10
	conn2 := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	conn2.FakeMD5Sig = true
	if err := injectWrongSeqClientHello(1500, bigTpl, conn2, nil, nil, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !conn2.MD5SigSkipped.Load() || conn2.ExpectsNoServerAck() {
		t.Fatal("overflowed MD5 option should set MD5SigSkipped and keep ExpectsNoServerAck=false")
	}
}

func TestInjectFakeNoAckAndFakeRST(t *testing.T) {
	tpl := make([]byte, 52) // 20B IPv4 + 32B TCP
	tpl[0] = 0x45
	binary.BigEndian.PutUint16(tpl[2:4], 52)
	binary.BigEndian.PutUint16(tpl[4:6], 200)
	tpl[8] = 64
	tpl[9] = 6
	copy(tpl[12:16], []byte{10, 0, 0, 2})
	copy(tpl[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(tpl[20:22], 40000)
	binary.BigEndian.PutUint16(tpl[22:24], 443)
	tpl[32] = 0x80 // 32B TCP header
	tpl[33] = 0x10 // ACK

	// FakeNoAck clears ACK flag on decoy ClientHello.
	conn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	conn.SynSeq = 10_000
	conn.FakeNoAck = true
	var gotDecoy []byte
	if err := injectWrongSeqClientHello(1500, tpl, conn, nil, nil, func(pkt []byte) error {
		gotDecoy = append([]byte(nil), pkt...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	flags := packet.GetTCPFlags(gotDecoy)
	if flags.ACK || !flags.PSH {
		t.Fatalf("FakeNoAck decoy flags = %+v, want ACK=false PSH=true", flags)
	}

	// FakeRST with MD5 + Repeat=3 emits 3 zero-payload RST+ACK packets with distinct IP IDs and MD5 digests.
	rstConn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	rstConn.SynSeq = 10_000
	rstConn.FakeMD5Sig = true
	rstConn.FakeRST = true
	rstConn.FakeRSTRepeat = 3
	var rsts [][]byte
	var ident uint16
	if err := injectFakeRST(tpl, rstConn, &ident, nil, func(pkt []byte) error {
		rsts = append(rsts, append([]byte(nil), pkt...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(rsts) != 3 {
		t.Fatalf("expected 3 fake RSTs, got %d", len(rsts))
	}
	ids := map[uint16]bool{}
	for i, p := range rsts {
		f := packet.GetTCPFlags(p)
		if !f.RST || !f.ACK || f.PSH || f.SYN || f.FIN {
			t.Fatalf("RST %d flags = %+v, want RST+ACK only", i, f)
		}
		if packet.TCPPayloadLen(p) != 0 {
			t.Fatalf("RST %d payload len = %d, want 0", i, packet.TCPPayloadLen(p))
		}
		if packet.TCPSeqNum(p) != 10_001 {
			t.Fatalf("RST %d seq = %d, want 10001", i, packet.TCPSeqNum(p))
		}
		id := packet.IPv4Ident(p)
		if ids[id] {
			t.Fatalf("duplicate IPv4 ID %d across fake RST repeats", id)
		}
		ids[id] = true
	}
	if bytes.Equal(rsts[0][56:72], rsts[1][56:72]) {
		t.Fatal("expected distinct MD5 digests across fake RST repeats")
	}

	// Safety guard: FakeRST with NO active invalidation emits zero packets.
	unsafeConn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	unsafeConn.FakeRST = true
	emitted := 0
	if err := injectFakeRST(tpl, unsafeConn, nil, nil, func([]byte) error {
		emitted++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if emitted != 0 {
		t.Fatalf("unsafe bare FakeRST emitted %d packets, want 0", emitted)
	}

	// Safety guard: FakeRST relying solely on FakeMD5Sig skips when TCP header overflows 60B.
	bigTpl := make([]byte, 64)
	bigTpl[0] = 0x45
	binary.BigEndian.PutUint16(bigTpl[2:4], 64)
	bigTpl[8] = 64
	bigTpl[9] = 6
	bigTpl[32] = 0xb0 // 44B TCP header
	bigTpl[33] = 0x10
	overflowConn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	overflowConn.FakeMD5Sig = true
	overflowConn.FakeRST = true
	if err := injectFakeRST(bigTpl, overflowConn, nil, nil, func([]byte) error {
		emitted++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if emitted != 0 {
		t.Fatalf("overflowed MD5-only FakeRST emitted %d packets, want 0", emitted)
	}

	// Safety guard: FakeRST with FakeAutoTTL > 0 but SynAckTTL == 0 (resolvedTTL == 0) emits zero packets.
	noTTLConn := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	noTTLConn.FakeAutoTTL = 2
	noTTLConn.FakeRST = true
	if err := injectFakeRST(tpl, noTTLConn, nil, nil, func([]byte) error {
		emitted++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if emitted != 0 {
		t.Fatalf("AutoTTL with SynAckTTL==0 FakeRST emitted %d packets, want 0", emitted)
	}

	// Safety guard: FakeRST with only FakeNoAck (no hard invalidation) emits zero packets.
	noAckRST := NewFakeInjectiveConnection(nil, "10.0.0.2", "1.1.1.1", 40000, 443, []byte("hello"), "wrong_seq", nil, 1, 0, 0)
	noAckRST.FakeNoAck = true
	noAckRST.FakeRST = true
	if err := injectFakeRST(tpl, noAckRST, nil, nil, func([]byte) error {
		emitted++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if emitted != 0 {
		t.Fatalf("FakeNoAck-only FakeRST emitted %d packets, want 0", emitted)
	}
}

func TestLinuxInjectorCloseSendRawRace(t *testing.T) {
	pkt := makeEthIPv4TCPFrame(20, 40, [4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 40000, 443)[ethernetHeaderLen:]
	// Active injector: concurrent sendRawPacket and Close must not race.
	actCtx, actCancel := context.WithCancel(context.Background())
	act := &FakeTcpInjector{
		rawFd:         -1,
		ctx:           actCtx,
		cancel:        actCancel,
		injectorReady: make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			_ = act.sendRawPacket(pkt)
		}
	}()
	act.Close()
	<-done

	// Passive injector: concurrent sendRawPacket and Close must not race.
	pasCtx, pasCancel := context.WithCancel(context.Background())
	pas := &passiveFakeTcpInjector{
		fd:            -1,
		linkHdr:       make([]byte, ethernetHeaderLen),
		ctx:           pasCtx,
		cancel:        pasCancel,
		injectorReady: make(chan struct{}),
	}
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		for i := 0; i < 50; i++ {
			_ = pas.sendRawPacket(pkt)
		}
	}()
	pas.Close()
	<-done2
}
