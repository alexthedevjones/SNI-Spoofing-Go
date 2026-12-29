package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sni-spoofing-go/config"
	"sni-spoofing-go/injection"
)

func TestClassifyRelayErr(t *testing.T) {
	if got := classifyRelayErr(nil); got != "" {
		t.Fatalf("nil -> %q, want empty", got)
	}
	if got := classifyRelayErr(net.ErrClosed); got != "" {
		t.Fatalf("net.ErrClosed -> %q, want empty", got)
	}
	if got := classifyRelayErr(syscall.ECONNRESET); got != "reset" {
		t.Fatalf("ECONNRESET -> %q, want reset", got)
	}
	if got := classifyRelayErr(syscall.EPIPE); got != "broken-pipe" {
		t.Fatalf("EPIPE -> %q, want broken-pipe", got)
	}
	if got := classifyRelayErr(errors.New("wsarecv: An existing connection was forcibly closed by the remote host")); got != "reset" {
		t.Fatalf("windows reset -> %q, want reset", got)
	}
}

func TestClassifyTestError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{syscall.ECONNRESET, "reset"},
		{errors.New("remote error: tls: handshake failure"), "tls"},
		{errors.New("unexpected HTTP status 502 Bad Gateway"), "http"},
		{errors.New("keep-alive connection dropped (attempted reconnect #2)"), "reset"},
		{errors.New("something else"), "error"},
	}
	for _, tc := range cases {
		if got := ClassifyTestError(tc.err); got != tc.want {
			t.Fatalf("ClassifyTestError(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestDoKeepAliveDNSJSON(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = fmt.Fprintf(w, `{"Status":0,"hit":%d}`, n)
	}))
	defer srv.Close()

	if err := doKeepAliveDNSJSON(context.Background(), srv.Client(), srv.URL, 3); err != nil {
		t.Fatalf("doKeepAliveDNSJSON(3) failed: %v", err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("hits = %d, want 3", got)
	}

	// Simulate DPI resetting the connection on the 2nd keep-alive request.
	var dropHits atomic.Int32
	dropSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dropHits.Add(1) == 2 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		_, _ = w.Write([]byte(`{"Status":0}`))
	}))
	defer dropSrv.Close()

	baseTr := dropSrv.Client().Transport.(*http.Transport).Clone()
	origDial := (&net.Dialer{}).DialContext
	var dials atomic.Int32
	baseTr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) > 1 {
			return nil, fmt.Errorf("keep-alive connection dropped")
		}
		return origDial(ctx, network, addr)
	}
	dropClient := &http.Client{Transport: baseTr}
	err := doKeepAliveDNSJSON(context.Background(), dropClient, dropSrv.URL, 3)
	if err == nil {
		t.Fatal("expected error when server closes on 2nd keep-alive request")
	}
	if !strings.Contains(err.Error(), "keep-alive request 2/3") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestExtendedMatrixCasesAndRecommendations(t *testing.T) {
	ext := ExtendedMatrixCases()
	if len(ext) == 0 {
		t.Fatal("ExtendedMatrixCases returned empty slice")
	}
	for _, tc := range ext {
		if tc.StrategyLabel() == "" || tc.StrategyLabel() == "base" {
			t.Fatalf("expected non-base strategy label for %+v", tc)
		}
		if tc.FakeRST && !(tc.FakeMD5Sig || tc.FakeBadChecksum || tc.FakeAutoTTL > 0) {
			t.Fatalf("unsafe FakeRST case without invalidation guard: %+v", tc)
		}
	}

	cfg := &config.Config{ConnectIP: "104.19.229.21", ConnectPort: 443, FakeSNI: "hcaptcha.com"}
	tc := MatrixCase{UTLS: "chrome", FakeRepeat: 2, SplitTLSRecord: true, FakeMD5Sig: true, FakeRST: true}
	cli := FormatRecommendedCLI("./sni-spoofing", cfg, injection.InjectorModePassive, tc)
	for _, want := range []string{"-fake-md5sig", "-fake-rst", "-split-tls-record", "-utls chrome"} {
		if !strings.Contains(cli, want) {
			t.Fatalf("CLI missing %q: %s", want, cli)
		}
	}
	ini := FormatRecommendedINI(cfg, injection.InjectorModePassive, tc)
	for _, want := range []string{"fake-md5sig = true", "fake-rst = true", "split-tls-record = true"} {
		if !strings.Contains(ini, want) {
			t.Fatalf("INI missing %q: %s", want, ini)
		}
	}
	_ = time.Second
}
