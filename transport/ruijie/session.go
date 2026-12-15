package ruijie

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// SessionEndError carries the gateway's raw close byte. Its meaning depends on
// the gateway; a close frame alone is not evidence of a second login.
type SessionEndError struct{ Reason byte }

func (e *SessionEndError) Error() string {
	return fmt.Sprintf("%v (reason %d)", ErrSessionEnded, e.Reason)
}
func (e *SessionEndError) Unwrap() error { return ErrSessionEnded }

func sessionEndError(payload []byte) error {
	if len(payload) == 0 {
		return ErrSessionEnded
	}
	return &SessionEndError{Reason: payload[0]}
}

// MTU leaves room for the Ruijie tag, DTLS AES-CBC/SHA384 and UDP/IPv4
// headers on a 1500-byte path (1497 bytes on the wire without compression).
const MTU = 1380

// MaxMTU is the capacity of each outgoing IPv4 packet buffer.
const MaxMTU = 4096

// Link matches the packet interface of mihomo's userspace IP stacks (mipstack / gVisor).
type Link interface {
	Read(buffers [][]byte, sizes []int, offset int) (int, error)
	Write(buffers [][]byte, offset int) (int, error)
}

const (
	frameIPv4      byte = 1
	frameControl   byte = 2
	frameHeartbeat byte = 4
	frameClose     byte = 8
	frameExtPing   byte = 20

	ctrlVersion byte = 1
	ctrlData    byte = 0
	ctrlACK     byte = 1

	cfgTLVAddress byte = 0x81
	cfgTLVDNS     byte = 0x82
	cfgTLVRoute   byte = 0x89
	cfgTLVOver    byte = 0x8d
)

type pendingCtrl struct {
	frame   []byte
	sentAt  time.Time
	retries int
}

// ConfigTLV is a raw configuration TLV sent by the gateway during tunnel negotiation.
type ConfigTLV struct {
	Type  byte
	Value []byte
}

// Session is a logged-in, configured RG-SSLVPN DTLS 1.2 tunnel.
type Session struct {
	Address           netip.Addr
	Netmask           netip.Addr
	Routing           Routing
	Params            TunnelParams
	ExtendedHeartbeat bool
	ExtraTLVs         []ConfigTLV // non-core config TLVs observed during negotiation

	gw     *Gateway
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc

	writeMu sync.Mutex

	mu                sync.Mutex
	link              Link
	closed            bool
	failure           error
	cfgDone           bool
	sendSeq           uint16
	recvSeq           uint16
	pending           map[uint16]*pendingCtrl
	lastRecv          time.Time
	heartbeatHold     time.Duration
	heartbeatInterval time.Duration
	pingSeq           uint16
	sentFrames        uint64
	receivedFrames    uint64
	receivedAtPing    uint64
	peerReceived      uint64
	receiveLoss       uint64

	ackNotify chan struct{}
	ready     chan struct{}
	closeOnce sync.Once
}

// Open logs in to the gateway, opens the DTLS 1.2 tunnel, negotiates the
// virtual IPv4 address and DNS over the reliable control channel, and returns
// the ready Session. Call Start(link) to begin pumping IP packets.
func Open(ctx context.Context, gw *Gateway, username, password string) (*Session, error) {
	auth, err := gw.Login(ctx, username, password)
	if err != nil {
		return nil, err
	}
	if !auth.Params.DTLS12 {
		gw.Logout()
		return nil, refused(fmt.Sprintf("gateway does not advertise DTLS 1.2 (%q); DTLS 1.0 is not supported", auth.Params.RawDTLSVersion))
	}

	candidates := auth.Params.OrderedEndpoints(gw.opt.Host)
	var (
		dtlsConn net.Conn
		chosen   netip.AddrPort
		dialErr  error
	)
	for _, ep := range candidates {
		attemptCtx := ctx
		var cancelAttempt context.CancelFunc
		if len(candidates) > 1 {
			attemptCtx, cancelAttempt = context.WithTimeout(ctx, 10*time.Second)
		}
		dtlsConn, dialErr = dialDTLS(attemptCtx, gw.opt.ListenUDP, ep, gw.opt.Host, auth.Params.Secret, gw.opt.SkipCertVerify)
		if cancelAttempt != nil {
			cancelAttempt()
		}
		if dialErr == nil {
			chosen = ep
			break
		}
	}
	if dialErr != nil {
		gw.Logout()
		return nil, dialErr
	}
	auth.Params.Endpoint = chosen

	sCtx, cancel := context.WithCancel(context.Background())
	s := &Session{
		Params:            auth.Params,
		ExtendedHeartbeat: auth.ExtendedHeartbeat,
		gw:                gw,
		conn:              dtlsConn,
		ctx:               sCtx,
		cancel:            cancel,
		recvSeq:           1,
		pending:           make(map[uint16]*pendingCtrl),
		lastRecv:          time.Now(),
		heartbeatHold:     180 * time.Second,
		heartbeatInterval: 30 * time.Second,
		ackNotify:         make(chan struct{}, 1),
		ready:             make(chan struct{}),
	}

	go s.guard(s.readLoop)
	go s.guard(s.maintainLoop)

	initTimeout := auth.Params.Timeout
	if initTimeout <= 0 || initTimeout > 30*time.Second {
		initTimeout = 30 * time.Second
	}
	initCtx, initCancel := context.WithTimeout(ctx, initTimeout)
	defer initCancel()

	// Step 1: authenticate DTLS channel with the 32-byte application SessionID.
	authTLV := make([]byte, 2+len(auth.Params.SessionID))
	authTLV[0] = 1
	authTLV[1] = byte(len(auth.Params.SessionID))
	copy(authTLV[2:], auth.Params.SessionID)

	seq, err := s.sendControl(authTLV)
	if err == nil {
		err = s.waitACK(initCtx, seq)
	}
	// Step 2: request virtual IP and DNS configuration.
	if err == nil {
		_, err = s.sendControl([]byte{2, 0})
	}
	if err == nil {
		select {
		case <-s.ready:
		case <-initCtx.Done():
			err = initCtx.Err()
		case <-s.ctx.Done():
			err = s.Failed()
			if err == nil {
				err = errors.New("tunnel closed during configuration")
			}
		}
	}
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("tunnel negotiation: %w", err)
	}
	if !s.Address.IsValid() {
		s.Close()
		return nil, errors.New("gateway completed configuration without assigning a virtual IP")
	}
	return s, nil
}

// Start attaches the userspace IP stack Link and begins forwarding outgoing IPv4 packets.
func (s *Session) Start(link Link) {
	s.mu.Lock()
	s.link = link
	s.mu.Unlock()
	go s.guard(s.sendLoop)
}

// Failed returns the terminal error if the tunnel has failed, or nil while healthy.
func (s *Session) Failed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failure
}

// Close shuts down the DTLS tunnel and performs best-effort portal logout.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.cancel()
		_ = s.conn.Close()
		go s.gw.Logout()
	})
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	if !s.closed && s.failure == nil {
		s.failure = err
		s.cancel()
	}
	s.mu.Unlock()
	_ = s.conn.Close()
}

func (s *Session) guard(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			s.fail(fmt.Errorf("internal error in Ruijie engine: %v", r))
		}
	}()
	fn()
}

func (s *Session) writeFrame(frame []byte) error {
	if len(frame) > maxLZOSize {
		return errors.New("tunnel datagram exceeds max size")
	}
	select {
	case <-s.ctx.Done():
		if err := s.Failed(); err != nil {
			return err
		}
		return net.ErrClosed
	default:
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	isExtPing := len(frame) == 39 && frame[0] == frameExtPing
	if isExtPing {
		s.mu.Lock()
		binary.BigEndian.PutUint16(frame[5:7], s.pingSeq)
		binary.BigEndian.PutUint64(frame[7:15], s.sentFrames+1)
		binary.BigEndian.PutUint64(frame[15:23], s.receivedFrames)
		binary.BigEndian.PutUint64(frame[23:31], s.peerReceived)
		binary.BigEndian.PutUint64(frame[31:39], s.receiveLoss)
		s.mu.Unlock()
	}

	wire := frame
	if s.Params.Compression {
		var err error
		wire, err = lzoCompress(frame)
		if err != nil {
			return err
		}
	}

	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	n, err := s.conn.Write(wire)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err == nil {
		s.mu.Lock()
		s.sentFrames++
		if isExtPing {
			s.pingSeq++
		}
		s.mu.Unlock()
	}
	return err
}

func (s *Session) sendControl(tlv []byte) (uint16, error) {
	s.mu.Lock()
	s.sendSeq++
	seq := s.sendSeq
	frame := make([]byte, 9+len(tlv))
	frame[0] = frameControl
	frame[1] = ctrlVersion
	frame[2] = ctrlData
	binary.BigEndian.PutUint16(frame[3:5], uint16(len(tlv)))
	binary.BigEndian.PutUint16(frame[5:7], seq)
	copy(frame[9:], tlv)
	s.pending[seq] = &pendingCtrl{frame: frame, sentAt: time.Now()}
	s.mu.Unlock()
	return seq, s.writeFrame(frame)
}

func (s *Session) sendACK(seq uint16) error {
	frame := []byte{frameControl, ctrlVersion, ctrlACK, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(frame[7:9], seq)
	return s.writeFrame(frame)
}

func (s *Session) waitACK(ctx context.Context, seq uint16) error {
	for {
		s.mu.Lock()
		_, stillPending := s.pending[seq]
		s.mu.Unlock()
		if !stillPending {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			if err := s.Failed(); err != nil {
				return err
			}
			return net.ErrClosed
		case <-s.ackNotify:
		}
	}
}

func (s *Session) readLoop() {
	buf := make([]byte, 65536)
	pkts := make([][]byte, 1)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			s.fail(err)
			return
		}
		if n == 0 {
			continue
		}

		data := buf[:n]
		if s.Params.Compression {
			data, err = lzoDecompress(data, maxLZOSize)
			if err != nil {
				s.fail(fmt.Errorf("lzo decompress: %w", err))
				return
			}
		}
		if len(data) == 0 {
			s.fail(errors.New("empty tunnel frame"))
			return
		}

		s.mu.Lock()
		s.receivedFrames++
		link := s.link
		s.mu.Unlock()

		switch data[0] {
		case frameIPv4:
			pkt := data[1:]
			if len(pkt) < 20 || pkt[0]>>4 != 4 || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
				continue
			}
			if link != nil {
				pkts[0] = pkt
				if _, err := link.Write(pkts, 0); err != nil {
					s.fail(err)
					return
				}
			}

		case frameControl:
			if err := s.handleControl(data[1:]); err != nil {
				s.fail(err)
				return
			}

		case frameHeartbeat, frameExtPing:
			if err := s.handleHeartbeat(data); err != nil {
				s.fail(err)
				return
			}

		case frameClose:
			s.fail(sessionEndError(data[1:]))
			return

		default:
			// Ignore unknown frame types rather than killing an otherwise live tunnel.
		}
	}
}

func (s *Session) handleControl(body []byte) error {
	if len(body) < 8 || body[0] != ctrlVersion || body[1] > ctrlACK {
		return errors.New("malformed control header")
	}
	payloadLen := int(binary.BigEndian.Uint16(body[2:4]))
	if len(body) != 8+payloadLen {
		return errors.New("control payload length mismatch")
	}
	if body[1] == ctrlACK {
		ack := binary.BigEndian.Uint16(body[6:8])
		s.mu.Lock()
		delete(s.pending, ack)
		s.mu.Unlock()
		select {
		case s.ackNotify <- struct{}{}:
		default:
		}
		return nil
	}

	seq := binary.BigEndian.Uint16(body[4:6])
	s.mu.Lock()
	expected := s.recvSeq
	if seq != expected {
		s.mu.Unlock()
		if int16(seq-expected) < 0 {
			return s.sendACK(seq)
		}
		return nil
	}
	err := s.applyConfigTLVsLocked(body[8:])
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.recvSeq++
	s.mu.Unlock()
	return s.sendACK(seq)
}

func (s *Session) applyConfigTLVsLocked(raw []byte) error {
	doneNow := false
	for len(raw) > 0 {
		if len(raw) < 2 || int(raw[1]) > len(raw)-2 {
			return errors.New("truncated configuration TLV")
		}
		typ, n := raw[0], int(raw[1])
		val := raw[2 : 2+n]
		raw = raw[2+n:]

		switch typ {
		case cfgTLVAddress:
			if len(val) != 8 {
				return errors.New("invalid virtual IP TLV length")
			}
			addr := netip.AddrFrom4([4]byte(val[:4]))
			if addr.IsUnspecified() || addr.IsMulticast() {
				return errors.New("invalid assigned virtual IP")
			}
			if s.cfgDone && addr != s.Address {
				return errors.New("assigned virtual IP changed; reconnect required")
			}
			s.Address = addr
			s.Netmask = netip.AddrFrom4([4]byte(val[4:8]))

		case cfgTLVDNS:
			if len(val)%4 != 0 {
				return errors.New("invalid DNS TLV length")
			}
			s.Routing.DNS = nil
			for len(val) >= 4 {
				ip := netip.AddrFrom4([4]byte(val[:4]))
				if !ip.IsUnspecified() {
					s.Routing.DNS = append(s.Routing.DNS, ip.String())
				}
				val = val[4:]
			}

		case cfgTLVRoute:
			if rg, ok := parseRouteTLV(val); ok {
				s.Routing.IP = append(s.Routing.IP, rg)
			}

		case cfgTLVOver:
			doneNow = true
		default:
			s.ExtraTLVs = append(s.ExtraTLVs, ConfigTLV{Type: typ, Value: append([]byte(nil), val...)})
		}
	}
	if doneNow && !s.cfgDone {
		s.cfgDone = true
		close(s.ready)
	}
	return nil
}

func (s *Session) handleHeartbeat(data []byte) error {
	if len(data) < 5 || (s.ExtendedHeartbeat && len(data) < 39) {
		return errors.New("truncated heartbeat frame")
	}
	hold := binary.BigEndian.Uint16(data[1:3])
	interval := binary.BigEndian.Uint16(data[3:5])
	if hold < 1 || interval < 1 || interval > hold {
		return errors.New("invalid heartbeat timing parameters")
	}
	s.mu.Lock()
	s.lastRecv = time.Now()
	s.heartbeatHold = time.Duration(hold) * time.Second
	s.heartbeatInterval = time.Duration(interval) * time.Second
	if s.ExtendedHeartbeat {
		s.receiveLoss = binary.BigEndian.Uint64(data[15:23]) - s.receivedFrames
		s.peerReceived = binary.BigEndian.Uint64(data[23:31])
	}
	s.mu.Unlock()
	return nil
}

func (s *Session) sendLoop() {
	s.mu.Lock()
	link := s.link
	s.mu.Unlock()
	if link == nil {
		return
	}

	const batch = 64
	// Reserve 1 byte at offset 0 for the frameIPv4 tag so we avoid an extra copy per packet.
	buffers := make([][]byte, batch)
	for i := range buffers {
		buffers[i] = make([]byte, 1+MaxMTU)
		buffers[i][0] = frameIPv4
	}
	sizes := make([]int, batch)

	for {
		n, err := link.Read(buffers, sizes, 1)
		if err != nil && !errors.Is(err, io.ErrShortBuffer) {
			s.fail(err)
			return
		}
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz < 20 {
				continue
			}
			pkt := buffers[i][1 : 1+sz]
			if pkt[0]>>4 != 4 || int(binary.BigEndian.Uint16(pkt[2:4])) != sz {
				continue
			}
			buffers[i][0] = frameIPv4
			if err := s.writeFrame(buffers[i][:1+sz]); err != nil {
				s.fail(err)
				return
			}
		}
	}
}

// ErrWakeProbe marks a failed post-suspend health check on an established tunnel.
var ErrWakeProbe = errors.New("tunnel unresponsive after wake")

// OnWakeFailure lets the active outbound reconnect even when idle.
func (s *Session) OnWakeFailure(reconnect func()) {
	context.AfterFunc(s.ctx, func() {
		if errors.Is(s.Failed(), ErrWakeProbe) {
			reconnect()
		}
	})
}

type heartbeatState struct {
	lastWall, lastPing time.Time
	probeStart         time.Time
	probeFrames        uint64
}

// tick runs under s.mu. On macOS the monotonic clock can stop during sleep,
// so compare wall times for suspend detection and use elapsed time for retries.
func (h *heartbeatState) tick(s *Session, now time.Time) (bool, error) {
	wall := now.Round(0)
	woke := s.cfgDone && !h.lastWall.IsZero() && wall.Sub(h.lastWall) >= 5*time.Second
	h.lastWall = wall
	if woke {
		h.probeStart, h.probeFrames = now, s.receivedFrames
	}
	interval := s.heartbeatInterval
	if !h.probeStart.IsZero() {
		switch {
		case s.receivedFrames != h.probeFrames:
			// Traffic also proves liveness when the gateway delays its heartbeat.
			h.probeStart = time.Time{}
			s.lastRecv = now
		case now.Sub(h.probeStart) >= 8*time.Second:
			return false, ErrWakeProbe
		default:
			interval = min(interval, 2*time.Second)
		}
	} else if now.Sub(s.lastRecv) > s.heartbeatHold+10*time.Second && s.receivedFrames == s.receivedAtPing {
		return false, errors.New("heartbeat timed out")
	}
	if !woke && now.Sub(h.lastPing) < interval {
		return false, nil
	}
	h.lastPing = now
	s.receivedAtPing = s.receivedFrames
	return true, nil
}

func (s *Session) maintainLoop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	var heartbeat heartbeatState
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now() // a queued tick may predate sleep
			var (
				retries [][]byte
				ping    []byte
				failure error
			)
			s.mu.Lock()
			for _, p := range s.pending {
				if now.Sub(p.sentAt) >= time.Second {
					if p.retries >= 10 {
						failure = errors.New("control acknowledgement timed out")
						break
					}
					p.retries++
					p.sentAt = now
					retries = append(retries, p.frame)
				}
			}
			var sendPing bool
			if failure == nil {
				sendPing, failure = heartbeat.tick(s, now)
			}
			if sendPing {
				holdSecs := uint16(s.heartbeatHold / time.Second)
				intvSecs := uint16(s.heartbeatInterval / time.Second)
				if s.ExtendedHeartbeat {
					ping = make([]byte, 39)
					ping[0] = frameExtPing
				} else {
					ping = make([]byte, 5)
					ping[0] = frameHeartbeat
				}
				binary.BigEndian.PutUint16(ping[1:3], holdSecs)
				binary.BigEndian.PutUint16(ping[3:5], intvSecs)
			}
			s.mu.Unlock()

			if failure != nil {
				s.fail(failure)
				return
			}
			for _, f := range retries {
				if err := s.writeFrame(f); err != nil {
					s.fail(err)
					return
				}
			}
			if ping != nil {
				if err := s.writeFrame(ping); err != nil {
					if !heartbeat.probeStart.IsZero() {
						err = fmt.Errorf("%w: %w", ErrWakeProbe, err)
					}
					s.fail(err)
					return
				}
			}
		}
	}
}
