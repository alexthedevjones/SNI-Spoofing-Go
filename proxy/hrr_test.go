package proxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"sni-spoofing-go/packet"
)

func buildTestHRRRecord() []byte {
	// RFC 8446 §4.1.3 HRR magic random
	hrrRandom := []byte{
		0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
		0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
		0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
	}
	rec := make([]byte, 64)
	rec[0] = 22
	rec[1], rec[2] = 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(rec)-5))
	rec[5] = 2 // ServerHello
	rec[8] = byte(len(rec) - 9)
	rec[9], rec[10] = 0x03, 0x03
	copy(rec[11:43], hrrRandom)
	return rec
}

func TestRelayWithOptionalHRR_SplitsSecondClientHelloAfterCCS(t *testing.T) {
	clientSide, proxyIn := net.Pipe()
	proxyOut, serverSide := net.Pipe()
	defer clientSide.Close()
	defer proxyIn.Close()
	defer proxyOut.Close()
	defer serverSide.Close()

	ch2, err := packet.BuildLegacyClientHelloRecord("blocked.example.com")
	if err != nil {
		t.Fatalf("BuildLegacyClientHelloRecord: %v", err)
	}
	hrr := buildTestHRRRecord()
	ccs := []byte{20, 0x03, 0x03, 0x00, 0x01, 0x01}
	appClient := []byte("client-app-payload")
	appServer := []byte("server-app-payload")

	opts := Options{
		SplitTLSRecord: true,
		SNIChunk:       3,
		FragmentDelay:  0,
		Quiet:          true,
	}
	logger := log.New(io.Discard, "", 0)

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayWithOptionalHRR(proxyIn, proxyOut, true, opts, logger, nil, nil, nil)
	}()

	// Server goroutine: sends HRR, reads CCS + split ClientHello #2 records + appClient, sends appServer.
	serverErr := make(chan error, 1)
	var recCount int
	var reassembledCH2 bytes.Buffer
	go func() {
		if _, err := serverSide.Write(hrr); err != nil {
			serverErr <- err
			return
		}
		gotCCS, err := packet.ReadTLSRecord(serverSide)
		if err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(gotCCS, ccs) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		// Read multiple split TLS handshake records until full ClientHello #2 body is received.
		wantBodyLen := len(ch2) - 5
		for reassembledCH2.Len() < wantBodyLen {
			rec, err := packet.ReadTLSRecord(serverSide)
			if err != nil {
				serverErr <- err
				return
			}
			if rec[0] != 22 {
				serverErr <- io.ErrUnexpectedEOF
				return
			}
			recCount++
			reassembledCH2.Write(rec[5:])
		}
		gotApp := make([]byte, len(appClient))
		if _, err := io.ReadFull(serverSide, gotApp); err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(gotApp, appClient) {
			serverErr <- io.ErrShortWrite
			return
		}
		if _, err := serverSide.Write(appServer); err != nil {
			serverErr <- err
			return
		}
		_ = serverSide.Close()
		serverErr <- nil
	}()

	// Client side: reads full HRR, sends CCS + ClientHello #2 + appClient, reads appServer.
	gotHRR := make([]byte, len(hrr))
	if _, err := io.ReadFull(clientSide, gotHRR); err != nil {
		t.Fatalf("client read HRR: %v", err)
	}
	if !bytes.Equal(gotHRR, hrr) {
		t.Fatal("client received corrupted HRR")
	}
	if _, err := clientSide.Write(ccs); err != nil {
		t.Fatalf("client write CCS: %v", err)
	}
	if _, err := clientSide.Write(ch2); err != nil {
		t.Fatalf("client write CH2: %v", err)
	}
	if _, err := clientSide.Write(appClient); err != nil {
		t.Fatalf("client write app: %v", err)
	}
	gotServerApp := make([]byte, len(appServer))
	if _, err := io.ReadFull(clientSide, gotServerApp); err != nil {
		t.Fatalf("client read server app: %v", err)
	}
	if !bytes.Equal(gotServerApp, appServer) {
		t.Fatalf("client got %q, want %q", gotServerApp, appServer)
	}
	_ = clientSide.Close()

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server")
	}
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relayWithOptionalHRR did not finish")
	}

	if recCount < 2 {
		t.Fatalf("expected ClientHello #2 to be split into >= 2 TLS records, got %d", recCount)
	}
	if !bytes.Equal(reassembledCH2.Bytes(), ch2[5:]) {
		t.Fatal("reassembled ClientHello #2 payload mismatch")
	}
}

func TestRelayWithOptionalHRR_NormalServerHelloPassesThrough(t *testing.T) {
	clientSide, proxyIn := net.Pipe()
	proxyOut, serverSide := net.Pipe()
	defer clientSide.Close()
	defer proxyIn.Close()
	defer proxyOut.Close()
	defer serverSide.Close()

	normalSH := buildTestHRRRecord()
	normalSH[11] ^= 0xff // flip magic random -> normal ServerHello

	opts := Options{
		SplitTLSRecord: true,
		SNIChunk:       3,
		Quiet:          true,
	}
	logger := log.New(io.Discard, "", 0)

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayWithOptionalHRR(proxyIn, proxyOut, true, opts, logger, nil, nil, nil)
	}()

	clientMsg := []byte("finished-and-app-data")
	serverGot := make(chan []byte, 1)
	go func() {
		_, _ = serverSide.Write(normalSH)
		buf := make([]byte, len(clientMsg))
		_, _ = io.ReadFull(serverSide, buf)
		serverGot <- buf
		_ = serverSide.Close()
	}()

	gotSH := make([]byte, len(normalSH))
	if _, err := io.ReadFull(clientSide, gotSH); err != nil {
		t.Fatalf("client read normal SH: %v", err)
	}
	if !bytes.Equal(gotSH, normalSH) {
		t.Fatal("normal ServerHello corrupted")
	}
	if _, err := clientSide.Write(clientMsg); err != nil {
		t.Fatalf("client write: %v", err)
	}
	_ = clientSide.Close()

	select {
	case got := <-serverGot:
		if !bytes.Equal(got, clientMsg) {
			t.Fatalf("server got %q, want %q", got, clientMsg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server")
	}
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relayWithOptionalHRR did not finish")
	}
}

func TestRelayWithOptionalHRR_ClientAlertAfterHRR(t *testing.T) {
	clientSide, proxyIn := net.Pipe()
	proxyOut, serverSide := net.Pipe()
	defer clientSide.Close()
	defer proxyIn.Close()
	defer proxyOut.Close()
	defer serverSide.Close()

	hrr := buildTestHRRRecord()
	alert := []byte{21, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	opts := Options{
		EnableFragment: true,
		SNIChunk:       3,
		Quiet:          true,
	}
	logger := log.New(io.Discard, "", 0)

	var handshakeCalled, liveStarted, liveSucceeded atomic.Bool
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayWithOptionalHRR(
			proxyIn, proxyOut, true, opts, logger,
			func(_ bool) { handshakeCalled.Store(true) },
			func() { liveSucceeded.Store(true) },
			nil,
			func() { liveStarted.Store(true) },
			func() {},
		)
	}()

	serverGot := make(chan []byte, 1)
	go func() {
		_, _ = serverSide.Write(hrr)
		buf := make([]byte, len(alert))
		_, _ = io.ReadFull(serverSide, buf)
		serverGot <- buf
		_ = serverSide.Close()
	}()

	gotHRR := make([]byte, len(hrr))
	if _, err := io.ReadFull(clientSide, gotHRR); err != nil {
		t.Fatalf("client read HRR: %v", err)
	}
	if _, err := clientSide.Write(alert); err != nil {
		t.Fatalf("client write alert: %v", err)
	}
	_ = clientSide.Close()

	select {
	case got := <-serverGot:
		if !bytes.Equal(got, alert) {
			t.Fatalf("server got %x, want %x", got, alert)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server alert")
	}
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relayWithOptionalHRR did not finish on client alert")
	}
	if handshakeCalled.Load() || liveStarted.Load() || liveSucceeded.Load() {
		t.Fatalf("client Alert after HRR must not mark IP healthy: handshake=%v liveStart=%v liveSuccess=%v",
			handshakeCalled.Load(), liveStarted.Load(), liveSucceeded.Load())
	}
}

func TestRelayWithOptionalHRR_EarlyServerEOFAfterHRRDoesNotHang(t *testing.T) {
	clientSide, proxyIn := net.Pipe()
	proxyOut, serverSide := net.Pipe()
	defer clientSide.Close()
	defer proxyIn.Close()
	defer proxyOut.Close()
	defer serverSide.Close()

	hrr := buildTestHRRRecord()
	opts := Options{
		EnableFragment: true,
		SNIChunk:       3,
		Quiet:          true,
	}
	logger := log.New(io.Discard, "", 0)

	var gotResult bool
	var resultVal bool
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayWithOptionalHRR(proxyIn, proxyOut, true, opts, logger, func(ok bool) {
			gotResult = true
			resultVal = ok
		}, nil, nil)
	}()

	// Server sends HRR then immediately closes before client sends CH2.
	go func() {
		_, _ = serverSide.Write(hrr)
		_ = serverSide.Close()
	}()

	gotHRR := make([]byte, len(hrr))
	if _, err := io.ReadFull(clientSide, gotHRR); err != nil {
		t.Fatalf("client read HRR: %v", err)
	}
	// Client stalls without closing; non-halfCloser net.Pipe() must unblock immediately.
	select {
	case <-relayDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("relayWithOptionalHRR stalled or hung after early server EOF during HRR")
	}
	if !gotResult || resultVal {
		t.Fatalf("expected onHandshakeResult(false), got called=%v ok=%v", gotResult, resultVal)
	}
}

func TestRelayWithOptionalHRR_EmptyEOFFailsHandshake(t *testing.T) {
	clientA, clientB := net.Pipe()
	serverA, serverB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()
	defer serverA.Close()

	// Upstream immediately closes without sending ServerHello (simulated DPI drop/reset).
	_ = serverB.Close()

	var gotResult bool
	var resultVal bool
	relayWithOptionalHRR(clientB, serverA, true, Options{Quiet: true}, nil, func(ok bool) {
		gotResult = true
		resultVal = ok
	}, nil, nil)
	if !gotResult || resultVal {
		t.Fatalf("gotResult=%v resultVal=%v, want gotResult=true resultVal=false", gotResult, resultVal)
	}
}

func TestRelayWithOptionalHRR_TLSAlertDoesNotRecordSuccess(t *testing.T) {
	clientA, clientB := net.Pipe()
	serverA, serverB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()
	defer serverA.Close()
	defer serverB.Close()

	// Upstream sends a TLS Alert record (ContentType=21) and closes.
	go func() {
		_, _ = serverB.Write([]byte{21, 3, 3, 0, 2, 2, 40})
		_ = serverB.Close()
	}()
	go func() {
		buf := make([]byte, 32)
		_, _ = clientA.Read(buf)
		_ = clientA.Close()
	}()

	var called bool
	relayWithOptionalHRR(clientB, serverA, true, Options{Quiet: true}, nil, func(ok bool) {
		called = true
	}, nil, nil)
	if called {
		t.Fatal("TLS Alert should not invoke onHandshakeResult(true)")
	}
}
