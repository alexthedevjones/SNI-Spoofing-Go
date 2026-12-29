//go:build windows

package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"sni-spoofing-go/injection"
)

const windowsConnectTimeout = 10 * time.Second

// dialOutgoing opens the upstream TCP connection without net.Dialer.Control.
// Using Control + syscall.Bind inside the standard dial path still produced
// "bind: An invalid argument was supplied" on some Windows setups; binding via
// the same syscalls outside Dial avoids that interaction.
func dialOutgoing(
	ctx context.Context,
	interfaceIPv4, connectIP string, connectPort int,
	fakeData []byte, bypassMethod string,
	incomingSock net.Conn,
	fakeInjector injection.TCPInjector,
	opts Options,
) (outgoingSock net.Conn, conn *injection.FakeInjectiveConnection, srcPort uint16, err error) {

	if net.ParseIP(interfaceIPv4).To4() == nil {
		return nil, nil, 0, fmt.Errorf("local interface IP is not IPv4: %q", interfaceIPv4)
	}
	rIP := net.ParseIP(connectIP).To4()
	if rIP == nil {
		return nil, nil, 0, fmt.Errorf("connect IP is not IPv4: %q", connectIP)
	}

	fd, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if e != nil {
		return nil, nil, 0, e
	}
	h := syscall.Handle(fd)

	closeSock := func() { _ = syscall.Closesocket(h) }

	if e = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); e != nil {
		closeSock()
		return nil, nil, 0, e
	}
	_ = syscall.SetsockoptInt(h, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)

	bindAddr := &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{0, 0, 0, 0}}
	if e = syscall.Bind(h, bindAddr); e != nil {
		closeSock()
		return nil, nil, 0, e
	}

	lsa, e := syscall.Getsockname(h)
	if e != nil {
		closeSock()
		return nil, nil, 0, e
	}
	switch la := lsa.(type) {
	case *syscall.SockaddrInet4:
		srcPort = uint16(la.Port)
	default:
		closeSock()
		return nil, nil, 0, fmt.Errorf("getsockname: unexpected address type %T", lsa)
	}

	conn = newFakeConn(interfaceIPv4, connectIP, connectPort, srcPort, fakeData, bypassMethod, incomingSock, opts)
	fakeInjector.RegisterConn(conn)

	raddr := &syscall.SockaddrInet4{
		Port: connectPort,
	}
	copy(raddr.Addr[:], rIP)

	var done atomic.Bool
	closeOnAbort := func() {
		if done.CompareAndSwap(false, true) {
			_ = syscall.Closesocket(h)
		}
	}
	timer := time.AfterFunc(windowsConnectTimeout, closeOnAbort)
	stopCancel := context.AfterFunc(ctx, closeOnAbort)
	e = syscall.Connect(h, raddr)
	timer.Stop()
	stopCancel()
	weOwnClose := done.CompareAndSwap(false, true)
	if !weOwnClose {
		if ctx.Err() != nil {
			e = fmt.Errorf("connect %s:%d: %w", connectIP, connectPort, ctx.Err())
		} else {
			e = fmt.Errorf("connect %s:%d: timed out", connectIP, connectPort)
		}
	}
	if e != nil {
		conn.Mu.Lock()
		conn.Monitor = false
		conn.Mu.Unlock()
		fakeInjector.UnregisterConn(conn)
		if weOwnClose {
			closeSock()
		}
		return nil, nil, 0, e
	}

	f := os.NewFile(uintptr(h), "")
	if f == nil {
		conn.Mu.Lock()
		conn.Monitor = false
		conn.Mu.Unlock()
		fakeInjector.UnregisterConn(conn)
		closeSock()
		return nil, nil, 0, fmt.Errorf("os.NewFile: nil file")
	}
	defer f.Close()

	outgoingSock, e = net.FileConn(f)
	if e != nil {
		conn.Mu.Lock()
		conn.Monitor = false
		conn.Mu.Unlock()
		fakeInjector.UnregisterConn(conn)
		return nil, nil, 0, e
	}
	if tc, ok := outgoingSock.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(11 * time.Second)
	}

	return outgoingSock, conn, srcPort, nil
}
