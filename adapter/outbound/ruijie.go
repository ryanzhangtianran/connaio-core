package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/ruijie"

	E "github.com/metacubex/sing/common/exceptions"
)

// Ruijie is a Ruijie RG-SSLVPN (DTLS 1.2) gateway as an outbound. Authentication
// and DTLS framing live in transport/ruijie; IPv4 packets run through the same
// userspace IP stack as WireGuard and EasyConnect (no TUN device, no root).
type Ruijie struct {
	*Base
	option RuijieOption

	mu         sync.Mutex
	closed     bool
	session    *ruijie.Session
	stack      ipStack
	resolver   resolver.Resolver
	connecting bool
	routing    *ruijie.Routing
	successor  *Ruijie
	done       chan struct{}
	lastError  error
	lastTry    time.Time
	kicks      []time.Time
	kicked     bool
	lastReason *int
}

type RuijieOption struct {
	BasicOption
	Name           string   `proxy:"name"`
	Server         string   `proxy:"server"`
	Port           int      `proxy:"port,omitempty"`
	UserName       string   `proxy:"username"`
	Password       string   `proxy:"password"`
	Realm          string   `proxy:"realm,omitempty"`
	HardwareID     string   `proxy:"hardware-id,omitempty"`
	MTU            int      `proxy:"mtu,omitempty"`
	SkipCertVerify *bool    `proxy:"skip-cert-verify,omitempty"`
	UDP            bool     `proxy:"udp,omitempty"`
	SkipRoutes     []string `proxy:"skip-routes,omitempty"`
}

func (o RuijieOption) skipCertVerify() bool {
	return o.SkipCertVerify == nil || *o.SkipCertVerify
}

func (o RuijieOption) key() string {
	return fmt.Sprintf("%s|%d|%s|%s|%s|%s|%t|%s",
		o.Server, o.Port, o.UserName, o.Password, o.Realm, o.HardwareID, o.skipCertVerify(), o.Interface)
}

// RuijieStatus is what the REST API reports for one Ruijie outbound.
type RuijieStatus struct {
	Name       string          `json:"name"`
	State      string          `json:"state"` // up, connecting, down
	Error      string          `json:"error,omitempty"`
	Kicked     bool            `json:"kicked,omitempty"`
	Address    string          `json:"address,omitempty"`
	Netmask    string          `json:"netmask,omitempty"`
	Endpoint   string          `json:"endpoint,omitempty"`
	Routing    *ruijie.Routing `json:"routing,omitempty"`
	Kicks      int             `json:"kicks,omitempty"`
	LastKick   time.Time       `json:"lastKick,omitzero"`
	LastReason *int            `json:"lastReason,omitempty"`
}

func NewRuijie(option RuijieOption) (*Ruijie, error) {
	if option.Server == "" || option.UserName == "" {
		return nil, E.New("ruijie needs server and username")
	}
	if option.Port == 0 {
		option.Port = 443
	}
	if option.MTU == 0 {
		option.MTU = ruijie.MTU
	}
	if option.MTU < 68 || option.MTU > ruijie.MaxMTU {
		return nil, fmt.Errorf("ruijie mtu must be between 68 and %d", ruijie.MaxMTU)
	}
	outbound := &Ruijie{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Ruijie,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

// ApplyRuijies updates the active Ruijie registry on config apply, handing over
// unchanged live tunnels to their replacement outbounds and closing dropped ones.
func ApplyRuijies(proxies map[string]C.Proxy) {
	old := ruijie.Routers()
	next := map[string]ruijie.Router{}
	for name, p := range proxies {
		r, ok := unwrapRuijie(p)
		if !ok {
			continue
		}
		if prev, _ := old[name].(*Ruijie); prev != nil && prev != r {
			prev.handOver(r)
		}
		next[name] = r
	}
	ruijie.SetRouters(next)
	for name, prev := range old {
		if next[name] != prev {
			_ = prev.(*Ruijie).Close()
		}
	}
	for _, inst := range next {
		inst.(*Ruijie).kick()
	}
}

func unwrapRuijie(p C.Proxy) (*Ruijie, bool) {
	var a any = p.Adapter()
	for {
		switch v := a.(type) {
		case *Ruijie:
			return v, true
		case interface{ Inner() ProxyAdapter }:
			a = v.Inner()
		default:
			return nil, false
		}
	}
}

// RuijieStatuses returns the status of every registered Ruijie outbound and
// triggers a background login for any that are down (subject to backoff).
func RuijieStatuses() []RuijieStatus {
	var statuses []RuijieStatus
	for _, inst := range ruijie.Routers() {
		r := inst.(*Ruijie)
		statuses = append(statuses, r.Status())
		r.kick()
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	return statuses
}

// ReconnectRuijie drops the named outbound's tunnel, clears any kick pause, and logs in again.
func ReconnectRuijie(name string) error {
	inst := ruijie.LookupRouter(name)
	if inst == nil {
		return fmt.Errorf("no Ruijie outbound named %s", name)
	}
	inst.(*Ruijie).Reconnect()
	return nil
}

var errRuijiePaused = errors.New("gateway repeatedly ended the session; automatic reconnect paused")

func (r *Ruijie) noteLost(err error) {
	if !errors.Is(err, ruijie.ErrSessionEnded) {
		return
	}
	r.lastReason = nil
	var end *ruijie.SessionEndError
	if errors.As(err, &end) {
		reason := int(end.Reason)
		r.lastReason = &reason
	}
	now := time.Now()
	r.kicks = append(slices.DeleteFunc(r.kicks, func(t time.Time) bool { return now.Sub(t) > kickWindow }), now)
	if len(r.kicks) >= kickLimit {
		r.kicked, r.lastError = true, errRuijiePaused
		log.Warnln("[Ruijie](%s) the gateway ended the session %d times in %s: automatic reconnect paused", r.Name(), len(r.kicks), kickWindow)
	}
}

func (r *Ruijie) Reconnect() {
	r.mu.Lock()
	r.kicked, r.kicks, r.lastError, r.lastReason = false, nil, nil, nil
	if !r.connecting {
		r.teardown()
	}
	r.mu.Unlock()
	r.kick()
}

func (r *Ruijie) handOver(to *Ruijie) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	same := r.option.key() == to.option.key()
	if same {
		to.mu.Lock()
		to.kicks, to.kicked, to.lastReason = r.kicks, r.kicked, r.lastReason
		if r.kicked {
			to.lastError, to.lastTry = r.lastError, r.lastTry
		}
		to.mu.Unlock()
	}
	// Keep gateway history across MTU changes, but never transfer a stack
	// (including one still being created) with a different packet size.
	reuse := same && r.option.MTU == to.option.MTU
	switch {
	case reuse && r.session != nil && r.session.Failed() == nil:
		to.mu.Lock()
		to.session, to.stack = r.session, r.stack
		to.resolver = to.newResolver(r.session.Routing.DNS)
		to.mu.Unlock()
		r.session, r.stack, r.resolver, r.routing = nil, nil, nil, nil
		return
	case reuse && r.connecting:
		to.mu.Lock()
		to.connecting, to.done = true, r.done
		to.mu.Unlock()
		r.successor = to
		return
	}
	r.teardown()
}

func (r *Ruijie) adopt(session *ruijie.Session, stack ipStack, err error) {
	s := r.successor
	for {
		s.mu.Lock()
		if s.closed && s.successor != nil {
			next := s.successor
			s.mu.Unlock()
			s = next
			continue
		}
		s.connecting = false
		s.lastTry, s.lastError = time.Now(), err
		if err == nil && !s.closed {
			s.session, s.stack = session, stack
			s.resolver = s.newResolver(session.Routing.DNS)
		} else if err == nil {
			session.Close()
			_ = stack.Close()
		}
		s.mu.Unlock()
		return
	}
}

func (r *Ruijie) kick() {
	r.mu.Lock()
	skip := r.closed || r.connecting || (r.session != nil && r.session.Failed() == nil) || r.waiting()
	r.mu.Unlock()
	if skip {
		return
	}
	go func() {
		if _, _, err := r.connect(context.Background()); err != nil && !errors.Is(err, errClosed) {
			log.Warnln("[Ruijie](%s) %s", r.Name(), err)
		}
	}()
}

func (r *Ruijie) waiting() bool {
	if r.kicked {
		return true
	}
	// Only the failed wake probe skips backoff. A failed login below still
	// gets the usual delay, including the longer pause for a refusal.
	if r.lastError == nil || errors.Is(r.lastError, ruijie.ErrWakeProbe) {
		return false
	}
	var refused *ruijie.RefusedError
	if errors.As(r.lastError, &refused) {
		return time.Since(r.lastTry) < 10*time.Minute
	}
	return time.Since(r.lastTry) < 30*time.Second
}

func (r *Ruijie) connect(ctx context.Context) (ipStack, resolver.Resolver, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, nil, errClosed
	}
	if r.session != nil {
		if err := r.session.Failed(); err == nil {
			stack, res := r.stack, r.resolver
			r.mu.Unlock()
			return stack, res, nil
		} else {
			log.Warnln("[Ruijie](%s) tunnel lost: %s", r.Name(), err)
			r.teardown()
			r.lastTry, r.lastError = time.Now(), fmt.Errorf("tunnel lost: %w", err)
			r.noteLost(err)
		}
	}
	if r.connecting {
		done := r.done
		r.mu.Unlock()
		select {
		case <-done:
			return r.connect(ctx)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if r.waiting() {
		err := r.lastError
		r.mu.Unlock()
		return nil, nil, err
	}
	r.connecting, r.done = true, make(chan struct{})
	r.mu.Unlock()

	session, stack, err := r.login()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.connecting = false
	defer close(r.done)
	r.lastTry, r.lastError = time.Now(), err
	if r.closed && r.successor != nil {
		r.adopt(session, stack, err)
		return nil, nil, errClosed
	}
	if err != nil {
		return nil, nil, err
	}
	if r.closed {
		session.Close()
		_ = stack.Close()
		return nil, nil, errClosed
	}
	r.session, r.stack, r.routing = session, stack, nil
	r.resolver = r.newResolver(session.Routing.DNS)
	return stack, r.resolver, nil
}

func (r *Ruijie) login() (*ruijie.Session, ipStack, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	gw, err := ruijie.NewGateway(ruijie.GatewayOption{
		Host:           r.option.Server,
		Port:           r.option.Port,
		Realm:          r.option.Realm,
		HardwareID:     r.option.HardwareID,
		SkipCertVerify: r.option.skipCertVerify(),
		DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
			return r.dialer.DialContext(ctx, "tcp", addr)
		},
		ListenUDP: func(ctx context.Context, endpoint netip.AddrPort) (net.PacketConn, error) {
			return r.dialer.ListenPacket(ctx, "udp", "", endpoint)
		},
	})
	if err != nil {
		return nil, nil, err
	}

	session, err := ruijie.Open(ctx, gw, r.option.UserName, r.option.Password)
	if err != nil {
		return nil, nil, E.Cause(err, "login")
	}

	stack, err := newIPStack(IPStackOption{Mode: ipStackAuto}, []netip.Prefix{netip.PrefixFrom(session.Address, 32)}, uint32(r.option.MTU))
	if err == nil {
		err = stack.Start()
	}
	if err != nil {
		session.Close()
		return nil, nil, E.Cause(err, "create stack")
	}
	session.Start(stack)
	name := r.Name()
	session.OnWakeFailure(func() {
		// Reloads can transfer the live session to another outbound.
		if current, ok := ruijie.LookupRouter(name).(*Ruijie); ok {
			current.kick()
		}
	})
	log.Infoln("[Ruijie](%s) tunnel up: address %s, endpoint %s, %d routes, mtu %d, lzo %t, DNS %v",
		r.Name(), session.Address, session.Params.Endpoint, len(session.Routing.IP), r.option.MTU, session.Params.Compression, session.Routing.DNS)
	return session, stack, nil
}

func (r *Ruijie) newResolver(servers []string) resolver.Resolver {
	if len(servers) == 0 {
		return nil
	}
	nss, err := dns.ParseNameServer(servers)
	if err != nil {
		log.Warnln("[Ruijie](%s) ignoring DNS %v: %s", r.Name(), servers, err)
		return nil
	}
	for i := range nss {
		nss[i].ProxyAdapter = r
	}
	return dns.NewResolver(dns.Config{Main: nss})
}

func (r *Ruijie) teardown() {
	if r.session != nil {
		r.session.Close()
		r.session = nil
	}
	if r.stack != nil {
		_ = r.stack.Close()
		r.stack = nil
	}
	r.resolver, r.routing = nil, nil
}

// Routing returns the gateway's advertised routes minus SkipRoutes, or nil while down.
func (r *Ruijie) Routing() *ruijie.Routing {
	r.mu.Lock()
	up := r.session != nil && r.session.Failed() == nil
	if up && r.routing == nil {
		rt := r.session.Routing.Without(r.option.SkipRoutes)
		r.routing = &rt
	}
	routing := r.routing
	r.mu.Unlock()
	if !up {
		r.kick()
		return nil
	}
	return routing
}

// Up reports whether this outbound already has a live tunnel for server:port and username.
func (r *Ruijie) Up(server string, port int, username string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.option.Server == server && r.option.Port == port && r.option.UserName == username &&
		r.session != nil && r.session.Failed() == nil
}

func (r *Ruijie) Status() RuijieStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := RuijieStatus{Name: r.Name(), State: "down", Kicked: r.kicked}
	for _, t := range r.kicks {
		if time.Since(t) <= kickWindow {
			s.Kicks, s.LastKick = s.Kicks+1, t
		}
	}
	if s.Kicked || s.Kicks > 0 {
		s.LastReason = r.lastReason
		if len(r.kicks) > 0 {
			s.LastKick = r.kicks[len(r.kicks)-1]
		}
	}
	switch {
	case r.session != nil && r.session.Failed() == nil:
		s.State = "up"
		s.Address = r.session.Address.String()
		if r.session.Netmask.IsValid() {
			s.Netmask = r.session.Netmask.String()
		}
		s.Endpoint = r.session.Params.Endpoint.String()
		routing := r.session.Routing
		s.Routing = &routing
	case r.connecting:
		s.State = "connecting"
	}
	if err := r.lastError; err != nil && s.State != "up" {
		s.Error = err.Error()
	}
	if r.session != nil {
		if err := r.session.Failed(); err != nil {
			s.Error = err.Error()
		}
	}
	return s
}

// DialContext implements C.ProxyAdapter.
func (r *Ruijie) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	stack, res, err := r.connect(ctx)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	if !metadata.Resolved() || res != nil {
		if res == nil {
			res = resolver.DefaultResolver
		}
		options := append(r.DialOptions(), dialer.WithResolver(res), dialer.WithNetDialer(ipStackNetDialer{stack: stack}))
		conn, err = dialer.NewDialer(options...).DialContext(ctx, "tcp", metadata.RemoteAddress())
	} else {
		conn, err = stack.DialTCP(ctx, "tcp", netip.AddrPort{}, metadata.AddrPort())
	}
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, E.New("conn is nil")
	}
	return NewConn(conn, r), nil
}

// ListenPacketContext implements C.ProxyAdapter.
func (r *Ruijie) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	stack, res, err := r.connect(ctx)
	if err != nil {
		return nil, err
	}
	if err = r.resolveUDP(ctx, metadata, res); err != nil {
		return nil, err
	}
	pc, err := stack.ListenUDP(ctx, "udp", netip.AddrPort{})
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, E.New("packetConn is nil")
	}
	return NewPacketConn(pc, r), nil
}

// ResolveUDP implements C.ProxyAdapter.
func (r *Ruijie) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	r.mu.Lock()
	res := r.resolver
	r.mu.Unlock()
	return r.resolveUDP(ctx, metadata, res)
}

func (r *Ruijie) resolveUDP(ctx context.Context, metadata *C.Metadata, res resolver.Resolver) error {
	if (!metadata.Resolved() || res != nil) && metadata.Host != "" {
		if res == nil {
			res = resolver.DefaultResolver
		}
		ip, err := resolveIPWithResolver(ctx, metadata.Host, r.prefer, res)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

// ProxyInfo implements C.ProxyAdapter.
func (r *Ruijie) ProxyInfo() C.ProxyInfo {
	info := r.Base.ProxyInfo()
	info.DialerProxy = r.option.DialerProxy
	return info
}

// IsL3Protocol implements C.ProxyAdapter.
func (r *Ruijie) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

// Close implements C.ProxyAdapter.
func (r *Ruijie) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.teardown()
	return nil
}
