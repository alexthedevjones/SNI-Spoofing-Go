//go:build linux

package injection

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/sys/unix"

	"sni-spoofing-go/connection"
	"sni-spoofing-go/packet"
)

const (
	sysctlNetNFQueueMaxLen = "/proc/sys/net/netfilter/nf_queue_maxlen"
	sysctlNetCoreRmemMax   = "/proc/sys/net/core/rmem_max"

	desiredNetlinkRcvBuf    = 8 * 1024 * 1024
	maxReasonableNFQueueLen = 65536
	nfqueueConnbytesRange   = "0:64"
)

func randomNFQueueID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func randomFwMark() (int, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		m := int(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
		if m != 0 {
			return m, nil
		}
	}
}

type FakeTcpInjector struct {
	nf          *nfqueue.Nfqueue
	rawFd       int
	Connections sync.Map
	// byLocalPort indexes flows by ephemeral local port when the IPv4 SrcIP on the wire
	// does not match ConnID.SrcIP (e.g. route-chosen address vs -interface IP).
	byLocalPort      sync.Map // uint16 -> *FakeInjectiveConnection
	connectIP        string
	connectIPs       []string
	connectPort      uint16
	nicMTU           int
	nfqueueNum       uint16
	fwMark           int
	fwRules          []fwRouteRule
	iptablesDelRules [][]string
	ctx              context.Context
	cancel           context.CancelFunc
	injectorReady    chan struct{}
	injectorOpenErr  error
	closeOnce        sync.Once
	fdMu             sync.RWMutex
	closed           bool
	injectWG         sync.WaitGroup
}

func NewFakeTcpInjector(interfaceIP string, connectIPv4s []string, connectPort uint16, mode InjectorMode) (TCPInjector, error) {
	if mode == InjectorModePassive {
		return newPassiveFakeTcpInjector(interfaceIP, connectIPv4s, connectPort)
	}
	return newNFQueueFakeTcpInjector(interfaceIP, connectIPv4s, connectPort)
}

func uniqueIPv4Strings(ips []string) []string {
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func newNFQueueFakeTcpInjector(interfaceIP string, connectIPv4s []string, connectPort uint16) (*FakeTcpInjector, error) {
	ips := uniqueIPv4Strings(connectIPv4s)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no upstream IPv4 addresses")
	}
	connectIP := ips[0]

	ctx, cancel := context.WithCancel(context.Background())

	qid, err := randomNFQueueID()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("nfqueue queue id: %w", err)
	}
	mark, err := randomFwMark()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("fw mark: %w", err)
	}

	mtu := nicMTUForLocalIPv4(interfaceIP)
	f := &FakeTcpInjector{
		connectIP:     connectIP,
		connectIPs:    ips,
		connectPort:   connectPort,
		nicMTU:        mtu,
		nfqueueNum:    qid,
		fwMark:        mark,
		ctx:           ctx,
		cancel:        cancel,
		rawFd:         -1,
		injectorReady: make(chan struct{}),
	}
	if mtu == 0 {
		log.Printf("injector: fallback MSS %d", fallbackTCPPayloadMax)
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create raw socket: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("IP_HDRINCL: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, f.fwMark); err != nil {
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("SO_MARK: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT); err != nil {
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("IP_MTU_DISCOVER: %w", err)
	}
	f.rawFd = fd

	if err := f.ensureMarkedRoute(); err != nil {
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("marked route: %w", err)
	}

	maxQLen := nfqueueMaxQueueLenFromSysctl()
	if maxQLen > 0 {
		log.Printf("nfqueue: max queue %d", maxQLen)
	}
	cfg := nfqueue.Config{
		NfQueue:      f.nfqueueNum,
		MaxPacketLen: maxIPv4DatagramLen(),
		MaxQueueLen:  maxQLen,
		Copymode:     nfqueue.NfQnlCopyPacket,
	}
	nf, err := nfqueue.Open(&cfg)
	if err != nil {
		f.cleanupMarkedRoute()
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("failed to open nfqueue: %w", err)
	}
	rcv := netlinkRecvBufFromSysctl()
	if err := nf.Con.SetReadBuffer(rcv); err != nil {
		log.Printf("nfqueue: recv buffer unchanged: %v", err)
	} else if rcv < desiredNetlinkRcvBuf {
		log.Printf("nfqueue: recv buffer %d", rcv)
	}
	f.nf = nf

	if err := f.setupIptables(); err != nil {
		nf.Close()
		f.cleanupMarkedRoute()
		syscall.Close(fd)
		cancel()
		return nil, fmt.Errorf("failed to setup iptables: %w", err)
	}

	return f, nil
}

// sysctlUint32 reads a single positive decimal integer from a /proc/sys path.
func sysctlUint32(path string) (uint32, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

// nfqueueMaxQueueLenFromSysctl returns net.netfilter.nf_queue_maxlen for nfqueue.Config,
// or 0 so go-nfqueue uses its built-in default (1024) when the sysctl is missing or invalid.
func nfqueueMaxQueueLenFromSysctl() uint32 {
	v, ok := sysctlUint32(sysctlNetNFQueueMaxLen)
	if !ok {
		return 0
	}
	if v > maxReasonableNFQueueLen {
		return maxReasonableNFQueueLen
	}
	return v
}

// maxIPv4DatagramLen caps the NFQUEUE userspace copy to IPv4+TCP headers (max 60+60=120 bytes).
func maxIPv4DatagramLen() uint32 {
	return 128
}

// netlinkRecvBufFromSysctl returns a recv buffer size capped by net.core.rmem_max so
// SetReadBuffer is less likely to fail on strict sysctl defaults.
func netlinkRecvBufFromSysctl() int {
	max, ok := sysctlUint32(sysctlNetCoreRmemMax)
	if !ok {
		return desiredNetlinkRcvBuf
	}
	if uint64(max) < uint64(desiredNetlinkRcvBuf) {
		return int(max)
	}
	return desiredNetlinkRcvBuf
}

type fwRouteRule struct {
	pref  int
	table string
}

func (f *FakeTcpInjector) ensureMarkedRoute() error {
	mark := fmt.Sprintf("0x%x", f.fwMark)
	addedTables := make(map[string]struct{})
	basePref := 12000 + int(f.nfqueueNum%500)

	for _, ip := range f.connectIPs {
		if err := runCmd("ip", "route", "get", ip, "mark", mark); err == nil {
			continue
		}
		table, err := routeTableForDestination(ip)
		if err != nil {
			f.cleanupMarkedRoute()
			return err
		}
		if table == "" {
			f.cleanupMarkedRoute()
			return fmt.Errorf("marked route for %s is unreachable and active route has no table", ip)
		}
		if _, already := addedTables[table]; !already {
			var addedPref int
			var addErr error
			for i := 0; i < 500; i++ {
				pref := 12000 + ((basePref - 12000 + i) % 500)
				prefStr := strconv.Itoa(pref)
				addErr = runCmd("ip", "rule", "add", "pref", prefStr, "fwmark", mark, "lookup", table)
				if addErr == nil {
					addedPref = pref
					break
				}
			}
			if addedPref == 0 {
				f.cleanupMarkedRoute()
				return addErr
			}
			f.fwRules = append(f.fwRules, fwRouteRule{pref: addedPref, table: table})
			addedTables[table] = struct{}{}
			log.Printf("route: fwmark %s lookup %s pref %d", mark, table, addedPref)
		}
		if err := runCmd("ip", "route", "get", ip, "mark", mark); err != nil {
			f.cleanupMarkedRoute()
			return fmt.Errorf("marked route for %s still unreachable after adding rule: %w", ip, err)
		}
	}
	return nil
}

func routeTableForDestination(dst string) (string, error) {
	out, err := exec.Command("ip", "route", "get", dst).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route get %s: %s: %w", dst, string(out), err)
	}
	return routeTableFromRouteGet(string(out)), nil
}

func isValidRouteTableName(s string) bool {
	if s == "" || s[0] == '-' || len(s) > 64 {
		return false
	}
	switch s {
	case "main", "local", "default":
		return true
	}
	if _, err := strconv.ParseUint(s, 10, 32); err == nil {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func routeTableFromRouteGet(out string) string {
	fields := strings.Fields(out)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "table" {
			if isValidRouteTableName(fields[i+1]) {
				return fields[i+1]
			}
			return "main"
		}
	}
	return "main"
}

func (f *FakeTcpInjector) cleanupMarkedRoute() {
	if len(f.fwRules) == 0 {
		return
	}
	mark := fmt.Sprintf("0x%x", f.fwMark)
	for i := len(f.fwRules) - 1; i >= 0; i-- {
		r := f.fwRules[i]
		if err := runCmd("ip", "rule", "del",
			"pref", strconv.Itoa(r.pref),
			"fwmark", mark,
			"lookup", r.table); err != nil {
			log.Printf("warn: cleanup ip rule (pref %d fwmark %s lookup %s): %v", r.pref, mark, r.table, err)
		}
	}
	f.fwRules = nil
}

func (f *FakeTcpInjector) installIptablesRule(args []string) error {
	ins := make([]string, 0, len(args)+3)
	ins = append(ins, "-w", "5", "-I")
	ins = append(ins, args...)
	if err := runCmd("iptables", ins...); err != nil {
		return err
	}
	del := make([]string, 0, len(args)+3)
	del = append(del, "-w", "5", "-D")
	del = append(del, args...)
	f.iptablesDelRules = append(f.iptablesDelRules, del)
	return nil
}

func (f *FakeTcpInjector) setupIptables() error {
	port := fmt.Sprintf("%d", f.connectPort)
	mark := fmt.Sprintf("0x%x", f.fwMark)
	queueNum := fmt.Sprintf("%d", f.nfqueueNum)

	useConnbytes := true
	for _, ip := range f.connectIPs {
		outArgs := func(withConnbytes bool) []string {
			a := []string{"OUTPUT", "-p", "tcp", "-d", ip, "--dport", port, "-m", "mark", "!", "--mark", mark}
			if withConnbytes {
				a = append(a, "-m", "connbytes", "--connbytes", nfqueueConnbytesRange, "--connbytes-dir", "both", "--connbytes-mode", "packets")
			}
			return append(a, "-j", "NFQUEUE", "--queue-num", queueNum, "--queue-bypass")
		}
		inArgs := func(withConnbytes bool) []string {
			a := []string{"INPUT", "-p", "tcp", "-s", ip, "--sport", port}
			if withConnbytes {
				a = append(a, "-m", "connbytes", "--connbytes", nfqueueConnbytesRange, "--connbytes-dir", "both", "--connbytes-mode", "packets")
			}
			return append(a, "-j", "NFQUEUE", "--queue-num", queueNum, "--queue-bypass")
		}

		if err := f.installIptablesRule(outArgs(useConnbytes)); err != nil {
			if useConnbytes {
				useConnbytes = false
				log.Printf("iptables: connbytes unavailable, falling back to full-flow queue")
				if err2 := f.installIptablesRule(outArgs(false)); err2 != nil {
					f.cleanupIptables()
					return fmt.Errorf("iptables OUTPUT rule (%s): %w", ip, err2)
				}
			} else {
				f.cleanupIptables()
				return fmt.Errorf("iptables OUTPUT rule (%s): %w", ip, err)
			}
		}

		if err := f.installIptablesRule(inArgs(useConnbytes)); err != nil {
			f.cleanupIptables()
			return fmt.Errorf("iptables INPUT rule (%s): %w", ip, err)
		}
	}

	if useConnbytes {
		log.Printf("iptables: ready queue=%s mark=%s targets=%d connbytes=%s", queueNum, mark, len(f.connectIPs), nfqueueConnbytesRange)
	} else {
		log.Printf("iptables: ready queue=%s mark=%s targets=%d", queueNum, mark, len(f.connectIPs))
	}
	return nil
}

func (f *FakeTcpInjector) cleanupIptables() {
	for i := len(f.iptablesDelRules) - 1; i >= 0; i-- {
		if err := runCmd("iptables", f.iptablesDelRules[i]...); err != nil {
			log.Printf("warn: cleanup iptables %v: %v", f.iptablesDelRules[i], err)
		}
	}
	f.iptablesDelRules = nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %s: %w", name, args, string(output), err)
	}
	return nil
}

func (f *FakeTcpInjector) Start() error {
	err := f.nf.RegisterWithErrorFunc(f.ctx,
		func(a nfqueue.Attribute) int {
			f.processPacket(a)
			return 0
		},
		func(e error) int {
			if f.ctx.Err() == nil {
				log.Printf("nfqueue error: %v", e)
			}
			return 0
		},
	)
	if err != nil {
		log.Printf("nfqueue register error: %v", err)
		f.injectorOpenErr = err
		close(f.injectorReady)
		return nil
	}
	close(f.injectorReady)
	<-f.ctx.Done()
	return nil
}

func (f *FakeTcpInjector) WaitInjectorReady() error {
	<-f.injectorReady
	return f.injectorOpenErr
}

func (f *FakeTcpInjector) Close() {
	f.closeOnce.Do(func() {
		f.cancel()
		f.fdMu.Lock()
		f.closed = true
		f.fdMu.Unlock()
		if f.nf != nil {
			f.nf.Close()
		}
		f.injectWG.Wait()
		f.fdMu.Lock()
		fd := f.rawFd
		f.rawFd = -1
		f.fdMu.Unlock()
		if fd >= 0 {
			syscall.Close(fd)
		}
		f.cleanupIptables()
		f.cleanupMarkedRoute()
	})
}

func (f *FakeTcpInjector) sendRawPacket(rawIP []byte) error {
	dstKey, ok := packet.IPv4DstKey(rawIP)
	if !ok {
		return fmt.Errorf("raw packet has no IPv4 destination")
	}
	sa := &syscall.SockaddrInet4{Port: 0, Addr: dstKey}
	f.fdMu.RLock()
	if f.closed || f.rawFd < 0 {
		f.fdMu.RUnlock()
		return syscall.EBADF
	}
	err := syscall.Sendto(f.rawFd, rawIP, 0, sa)
	f.fdMu.RUnlock()
	return err
}

func (f *FakeTcpInjector) acceptPacket(id uint32) {
	if err := f.nf.SetVerdict(id, nfqueue.NfAccept); err != nil && f.ctx.Err() == nil {
		log.Printf("nfqueue SetVerdict: %v", err)
	}
}

func (f *FakeTcpInjector) processPacket(a nfqueue.Attribute) {
	if a.PacketID == nil {
		log.Printf("nfqueue: missing packet id (cannot issue verdict)")
		return
	}
	id := *a.PacketID
	if a.Payload == nil {
		f.acceptPacket(id)
		return
	}
	payload := *a.Payload // raw IP packet

	if len(payload) < 40 || packet.IPVersion(payload) != 4 {
		f.acceptPacket(id)
		return
	}

	srcKey, okSrc := packet.IPv4SrcKey(payload)
	dstKey, okDst := packet.IPv4DstKey(payload)
	if !okSrc || !okDst {
		f.acceptPacket(id)
		return
	}
	srcPort := packet.TCPSrcPort(payload)
	dstPort := packet.TCPDstPort(payload)

	conn, outbound, ok := f.lookupConnQuad(srcKey, srcPort, dstKey, dstPort)
	if !ok {
		f.acceptPacket(id)
		return
	}
	c := conn
	c.Mu.Lock()
	if !c.Monitor {
		c.Mu.Unlock()
		f.acceptPacket(id)
		return
	}
	if outbound {
		f.onOutboundPacketLocked(id, payload, c)
	} else {
		f.onInboundPacketLocked(id, payload, c)
	}
}

func (f *FakeTcpInjector) lookupConnQuad(srcKey [4]byte, srcPort uint16, dstKey [4]byte, dstPort uint16) (conn *FakeInjectiveConnection, outbound bool, ok bool) {
	idOut := connection.ConnID{SrcIP: srcKey, SrcPort: srcPort, DstIP: dstKey, DstPort: dstPort}
	if v, ok := f.Connections.Load(idOut); ok {
		return v.(*FakeInjectiveConnection), true, true
	}
	idIn := connection.ConnID{SrcIP: dstKey, SrcPort: dstPort, DstIP: srcKey, DstPort: srcPort}
	if v, ok := f.Connections.Load(idIn); ok {
		return v.(*FakeInjectiveConnection), false, true
	}
	if v, ok := f.byLocalPort.Load(srcPort); ok {
		c := v.(*FakeInjectiveConnection)
		if dstKey == c.DstIPKey && dstPort == c.DstPort {
			return c, true, true
		}
	}
	if v, ok := f.byLocalPort.Load(dstPort); ok {
		c := v.(*FakeInjectiveConnection)
		if srcKey == c.DstIPKey && srcPort == c.DstPort {
			return c, false, true
		}
	}
	return nil, false, false
}

func (f *FakeTcpInjector) onUnexpectedPacketLocked(id uint32, raw []byte, conn *FakeInjectiveConnection, info string) {
	log.Printf("injector: %s %s", info, packet.PacketSummary(raw))
	if conn.Sock != nil {
		conn.Sock.Close()
	}
	if conn.PeerSock != nil {
		conn.PeerSock.Close()
	}
	conn.Monitor = false
	select {
	case conn.T2aChan <- "unexpected_close":
	default:
	}
	conn.Mu.Unlock()
	f.acceptPacket(id)
}

func (f *FakeTcpInjector) onInboundPacketLocked(id uint32, raw []byte, conn *FakeInjectiveConnection) {
	if conn.SynSeq == -1 {
		f.onUnexpectedPacketLocked(id, raw, conn, "unexpected inbound packet, no syn sent!")
		return
	}

	flags := packet.GetTCPFlags(raw)
	payloadLen := packet.TCPPayloadLen(raw)
	seqNum := packet.TCPSeqNum(raw)
	ackNum := packet.TCPAckNum(raw)

	if flags.ACK && flags.SYN && !flags.RST && !flags.FIN && payloadLen == 0 {
		if conn.SynAckSeq != -1 && conn.SynAckSeq != int64(seqNum) {
			f.onUnexpectedPacketLocked(id, raw, conn,
				fmt.Sprintf("unexpected inbound syn-ack, seq change! %d %d", seqNum, conn.SynAckSeq))
			return
		}
		expectedAck := uint32((uint32(conn.SynSeq) + 1) & 0xffffffff)
		if ackNum != expectedAck {
			f.onUnexpectedPacketLocked(id, raw, conn,
				fmt.Sprintf("unexpected inbound syn-ack, ack not matched! %d %d", ackNum, conn.SynSeq))
			return
		}
		conn.SynAckSeq = int64(seqNum)
		conn.SynAckTTL = packet.IPv4TTL(raw)
		conn.Mu.Unlock()
		f.acceptPacket(id)
		return
	}

	if flags.ACK && !flags.SYN && !flags.RST && !flags.FIN && conn.FakeInjectInProgress.Load() && !conn.FakeSent.Load() {
		conn.PostFakeAckObserved.Store(true)
		conn.Mu.Unlock()
		f.acceptPacket(id)
		return
	}

	// CDNs differ on seq/ack fields after the wrong-seq fake; accept any peer ACK-class reply.
	if postFakeInboundPermissiveOK(flags) && conn.FakeSent.Load() && conn.SynAckSeq != -1 {
		conn.Monitor = false
		select {
		case conn.T2aChan <- "fake_data_ack_recv":
		default:
		}
		conn.Mu.Unlock()
		f.acceptPacket(id)
		return
	}

	f.onUnexpectedPacketLocked(id, raw, conn, "unexpected inbound packet")
}

func (f *FakeTcpInjector) onOutboundPacketLocked(id uint32, raw []byte, conn *FakeInjectiveConnection) {
	if conn.FakeSent.Load() || conn.FakeInjectInProgress.Load() {
		conn.Mu.Unlock()
		f.acceptPacket(id)
		return
	}

	flags := packet.GetTCPFlags(raw)
	payloadLen := packet.TCPPayloadLen(raw)
	seqNum := packet.TCPSeqNum(raw)
	ackNum := packet.TCPAckNum(raw)

	if flags.SYN && !flags.ACK && !flags.RST && !flags.FIN && payloadLen == 0 {
		if ackNum != 0 {
			f.onUnexpectedPacketLocked(id, raw, conn, "unexpected outbound syn, ack_num is not zero!")
			return
		}
		if conn.SynSeq != -1 && conn.SynSeq != int64(seqNum) {
			f.onUnexpectedPacketLocked(id, raw, conn,
				fmt.Sprintf("unexpected outbound syn, seq not matched! %d %d", seqNum, conn.SynSeq))
			return
		}
		conn.SynSeq = int64(seqNum)
		conn.Mu.Unlock()
		f.acceptPacket(id)
		return
	}

	if flags.ACK && !flags.SYN && !flags.RST && !flags.FIN && payloadLen == 0 {
		expectedSeq := uint32((uint32(conn.SynSeq) + 1) & 0xffffffff)
		if conn.SynSeq == -1 || expectedSeq != seqNum {
			f.onUnexpectedPacketLocked(id, raw, conn,
				fmt.Sprintf("unexpected outbound ack, seq not matched! %d %d", seqNum, conn.SynSeq))
			return
		}
		expectedAck := uint32((uint32(conn.SynAckSeq) + 1) & 0xffffffff)
		if conn.SynAckSeq == -1 || ackNum != expectedAck {
			f.onUnexpectedPacketLocked(id, raw, conn,
				fmt.Sprintf("unexpected outbound ack, ack not matched! %d %d", ackNum, conn.SynAckSeq))
			return
		}
		rawCopy := make([]byte, len(raw))
		copy(rawCopy, raw)
		conn.FakeInjectInProgress.Store(true)
		conn.Mu.Unlock()

		// Accept the 3rd ACK first, then inject off the nfqueue callback.
		f.acceptPacket(id)
		f.fdMu.RLock()
		if f.closed {
			f.fdMu.RUnlock()
			conn.FakeInjectInProgress.Store(false)
			return
		}
		f.injectWG.Add(1)
		f.fdMu.RUnlock()
		go f.runFakeInjection(rawCopy, conn)
		return
	}

	f.onUnexpectedPacketLocked(id, raw, conn, "unexpected outbound packet")
}

// runFakeInjection injects the fake ClientHello via raw socket on a dedicated goroutine.
// It does not hold conn.Mu during inject/sleep so nfqueue can still process inbound ACKs (FakeInjectInProgress path).
func (f *FakeTcpInjector) runFakeInjection(rawCopy []byte, conn *FakeInjectiveConnection) {
	defer f.injectWG.Done()
	defer conn.FakeInjectInProgress.Store(false)
	shouldContinue := func() bool {
		return f.ctx.Err() == nil && conn.IsMonitoring()
	}

	conn.Mu.Lock()
	if !conn.Monitor {
		conn.Mu.Unlock()
		return
	}
	if conn.BypassMethod != "wrong_seq" {
		log.Printf("not implemented bypass method: %s", conn.BypassMethod)
		conn.AbortUnexpectedCloseLocked()
		conn.Mu.Unlock()
		return
	}
	conn.Mu.Unlock()

	repeat := conn.FakeRepeat
	if repeat < 1 {
		repeat = 1
	}
	total := len(conn.FakeData)
	mss := segmentMSS(f.nicMTU, rawCopy)
	segPerInject := (total + mss - 1) / mss
	if segPerInject < 1 {
		segPerInject = 1
	}
	var identCounter uint16
	for i := 0; i < repeat; i++ {
		if !shouldContinue() {
			return
		}
		if err := injectWrongSeqClientHello(f.nicMTU, rawCopy, conn, &identCounter, shouldContinue, f.sendRawPacket); err != nil {
			if err == errInjectionCanceled {
				return
			}
			log.Printf("inject fake ClientHello: %v", err)
			conn.Mu.Lock()
			conn.AbortUnexpectedCloseLocked()
			conn.Mu.Unlock()
			return
		}
		log.Printf("injector: fake ClientHello sent (%d/%d, %d bytes, %d segment(s))",
			i+1, repeat, total, segPerInject)
		if i+1 < repeat && conn.FakeDelay > 0 && !sleepWhileContinue(jitterDuration(conn.FakeDelay), shouldContinue) {
			return
		}
	}
	if conn.FakeRST && shouldContinue() {
		if err := injectFakeRST(rawCopy, conn, &identCounter, shouldContinue, f.sendRawPacket); err != nil {
			if err == errInjectionCanceled {
				return
			}
			log.Printf("inject fake RST: %v", err)
		}
	}
	conn.MarkFakeSent()
}

func (f *FakeTcpInjector) RegisterConn(conn *FakeInjectiveConnection) {
	f.Connections.Store(conn.ID, conn)
	f.byLocalPort.Store(conn.SrcPort, conn)
}

func (f *FakeTcpInjector) UnregisterConn(conn *FakeInjectiveConnection) {
	f.Connections.CompareAndDelete(conn.ID, conn)
	f.byLocalPort.CompareAndDelete(conn.SrcPort, conn)
}
