package helper

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
)

func TestReserveLoopbackPort(t *testing.T) {
	addr, token, err := reserveLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	if addr == "" || token == "" {
		t.Fatal("empty addr or token")
	}
}

func TestServeConnAuthAndConcurrentClientWrite(t *testing.T) {
	s := &server{token: "secret-token"}

	// Wrong token must be rejected without claiming auth.
	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		s.serveConn(s1)
	}()
	enc1 := json.NewEncoder(c1)
	dec1 := json.NewDecoder(c1)
	_ = enc1.Encode(Envelope{Type: MsgAuth, Token: "wrong"})
	var resp Envelope
	if err := dec1.Decode(&resp); err != nil {
		t.Fatalf("decode wrong-token resp: %v", err)
	}
	if resp.Type != MsgAuthFail {
		t.Fatalf("expected MsgAuthFail, got %q", resp.Type)
	}
	_ = c1.Close()
	<-done1

	// Valid client claims session; concurrent Status + Close must not race.
	c2, s2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		s.serveConn(s2)
	}()
	cli := &Client{
		token:    "secret-token",
		conn:     c2,
		enc:      json.NewEncoder(c2),
		pending:  make(map[int]chan Envelope),
		readDone: make(chan struct{}),
	}
	if err := cli.authenticate(json.NewDecoder(c2)); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	go cli.readLoop(json.NewDecoder(c2))

	// Second client after authClaimed must be rejected.
	c3, s3 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		s.serveConn(s3)
	}()
	_ = json.NewEncoder(c3).Encode(Envelope{Type: MsgAuth, Token: "secret-token"})
	var resp3 Envelope
	if err := json.NewDecoder(c3).Decode(&resp3); err != nil {
		t.Fatalf("decode second-client resp: %v", err)
	}
	if resp3.Type != MsgAuthFail {
		t.Fatalf("expected second client rejected with MsgAuthFail, got %q", resp3.Type)
	}
	_ = c3.Close()
	<-done3

	// Concurrent RPC call and Close must be race-free.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = cli.Stop(context.Background())
	}()
	_ = cli.Close()
	wg.Wait()
	<-done2
}
