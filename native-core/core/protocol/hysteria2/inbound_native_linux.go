//go:build linux && cgo && with_ngtcp2

package hysteria2

// Native Hysteria2 inbound. QUIC, TLS, HTTP/3 and protocol framing belong
// to the shared C transport. Go owns panel configuration and the existing
// Router compatibility boundary only.
import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/common/dialer"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
	"github.com/shenaba/2s-ui/core/transport/realm"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
	"github.com/shenaba/2s-ui/core/usersession"
)

const nativeSessionLimit = 256
const nativeSessionBudget = 32 << 20
const nativeUDPAssociations = 256
const nativeQueueLimit = 16 << 20

type Inbound struct {
	realmServer *realm.Server

	inbound.Adapter
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	listener   *listener.Listener
	tuic       *tuicConfig
	options    option.Hysteria2InboundOptions
	tx, rx     uint64
	udpTimeout time.Duration

	mu         sync.Mutex
	native     *mq.ServerListener
	wake       *mq.ServerWake
	changed    chan struct{}
	done       chan struct{}
	stopping   bool
	users      map[[32]byte]string
	sessions   map[uint64]*nativeSession
	queueBytes int
}
type nativeSession struct {
	owner                  *Inbound
	handle                 mq.ServerSession
	id                     uint64
	seen, dead, authorized bool
	user                   string
	credential             [32]byte
	peer                   *net.UDPAddr
	deadline               time.Time
	uuid                   [16]byte
	requests               map[int64]*mq.ServerTCPRequest
	packets                map[uint32]*nativePacketConn
}

func RegisterInbound(r *inbound.Registry) {
	inbound.Register[option.Hysteria2InboundOptions](r, C.TypeHysteria2, NewInbound)
}
func nativeTLSOptions(o *option.InboundTLSOptions) error {
	if o == nil || !o.Enabled {
		return C.ErrTLSRequired
	}
	if o.CertificateProvider == nil && o.ACME == nil &&
		(o.CertificatePath == "" || o.KeyPath == "") &&
		(len(o.Certificate) == 0 || len(o.Key) == 0) {
		return errors.New("native QUIC requires a TLS certificate source")
	}
	raw, e := json.Marshal(o)
	if e != nil {
		return e
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(raw, &fields); e != nil {
		return e
	}
	for key, value := range fields {
		switch key {
		case "enabled", "server_name", "certificate_path", "key_path", "alpn",
			"certificate", "key", "certificate_provider", "acme":
			continue
		case "min_version", "max_version":
			if string(value) == "\"1.3\"" {
				continue
			}
		}
		switch string(value) {
		case "false", "null", "0", "\"\"", "[]", "{}":
			continue
		}
		return fmt.Errorf("native Hysteria2 TLS option %s not implemented", key)
	}
	if len(o.ALPN) > 0 && (len(o.ALPN) != 1 || o.ALPN[0] != "h3") {
		return errors.New("native Hysteria2 requires h3 ALPN")
	}
	return nil
}
func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o option.Hysteria2InboundOptions) (adapter.Inbound, error) {
	if e := nativeTLSOptions(o.TLS); e != nil {
		return nil, e
	}
	// Do not silently drop previously supported options or fall back to Go.

	var err error
	var realmOptions *realm.Options
	if o.Realm != nil {
		if o.Realm.IPVersion != 0 && o.ListenOptions.Listen != nil {
			listenAddr := netip.Addr(*o.ListenOptions.Listen).Unmap()
			if o.Realm.IPVersion == 6 && listenAddr.Is4() {
				return nil, E.New("realm.ip_version 6 conflicts with listen address ", listenAddr)
			}
			if o.Realm.IPVersion == 4 && listenAddr.Is6() && !listenAddr.IsUnspecified() {
				return nil, E.New("realm.ip_version 4 conflicts with listen address ", listenAddr)
			}
		}
		var queryOptions adapter.DNSQueryOptions
		if o.Realm.STUNServersIsDomain() {
			queryOptions, err = dialer.NewDNSQueryOptions(ctx, o.Realm.STUNDomainResolver, true)
			if err != nil {
				return nil, E.Cause(err, "create realm STUN domain resolver")
			}
		}
		var httpClientTransport adapter.HTTPTransport
		httpClientTransport, err = service.FromContext[adapter.HTTPClientManager](ctx).ResolveTransport(ctx, logger, common.PtrValueOrDefault(o.Realm.HTTPClient))
		if err != nil {
			return nil, E.Cause(err, "create realm http client")
		}
		dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
		realmOptions = &realm.Options{
			ServerURL:   o.Realm.ServerURL,
			Token:       o.Realm.Token,
			RealmID:     o.Realm.RealmID,
			STUNServers: o.Realm.STUNServers,
			HTTPClient:  &http.Client{Transport: httpClientTransport},
			Resolver: func(ctx context.Context, host string, ipv4, ipv6 bool) ([]netip.Addr, error) {
				dnsOptions := queryOptions
				switch {
				case ipv4 && !ipv6:
					dnsOptions.Strategy = C.DomainStrategyIPv4Only
				case !ipv4 && ipv6:
					dnsOptions.Strategy = C.DomainStrategyIPv6Only
				}
				return dnsRouter.Lookup(ctx, host, dnsOptions)
			},
			Logger:    logger,
			IPVersion: o.Realm.IPVersion,
		}
		if o.Realm.PortMapping != nil && o.Realm.PortMapping.Enabled {
			realmOptions.PortMapping = &realm.PortMappingOptions{
				Timeout:  time.Duration(o.Realm.PortMapping.Timeout),
				Lifetime: time.Duration(o.Realm.PortMapping.Lifetime),
			}
		}
	}

	var realmServer *realm.Server
	if realmOptions != nil {
		realmServer, err = realm.NewServer(*realmOptions)
		if err != nil {
			return nil, err
		}
	}

	if o.Masquerade != nil && o.Masquerade.Type != "" {
		return nil, errors.New("native Hysteria2 HTTP masquerade not implemented")
	}
	var profile mq.Options
	if err := profile.SetBBRProfile(o.BBRProfile); err != nil {
		return nil, err
	}
	if e := mq.ValidateOptions(&option.OutboundTLSOptions{}, o.QUICOptions); e != nil {
		return nil, e
	}
	if o.UpMbps < 0 || o.DownMbps < 0 || uint64(o.UpMbps) > math.MaxUint64/125000 || uint64(o.DownMbps) > math.MaxUint64/125000 {
		return nil, errors.New("invalid Hysteria2 bandwidth")
	}
	if o.Obfs != nil {
		if o.Obfs.Type != "salamander" && o.Obfs.Type != "gecko" {
			return nil, errors.New("unknown Hysteria2 obfuscation")
		}
		if o.Obfs.Password == "" || len(o.Obfs.Password) > 128 || strings.IndexByte(o.Obfs.Password, 0) >= 0 {
			return nil, errors.New("invalid Hysteria2 obfuscation password")
		}
	}
	h := &Inbound{Adapter: inbound.NewAdapter(C.TypeHysteria2, tag), ctx: ctx, router: router, logger: logger,
		options: o, tx: uint64(o.UpMbps) * 125000, rx: uint64(o.DownMbps) * 125000, changed: make(chan struct{}), done: make(chan struct{}),
		sessions: make(map[uint64]*nativeSession), udpTimeout: C.UDPTimeout,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Listen: o.ListenOptions})}
	h.realmServer = realmServer
	if o.UDPTimeout != 0 {
		h.udpTimeout = time.Duration(o.UDPTimeout)
	}
	if h.udpTimeout <= 0 {
		return nil, errors.New("invalid Hysteria2 UDP timeout")
	}
	if e := h.UpdateUsers(o.Users); e != nil {
		return nil, e
	}
	return h, nil
}
func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	tlsConfig, e := boxTLS.NewServer(h.ctx, h.logger, *h.options.TLS)
	if e != nil {
		return e
	}
	if e = tlsConfig.Start(); e != nil {
		return e
	}
	scope.Add(tlsConfig.Close)

	pc, e := h.listener.ListenUDP()
	if e != nil {
		return e
	}
	scope.Add(h.listener.Close)
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		return errors.New("native Hysteria2 requires UDP descriptor")
	}
	fd, e := udp.File()
	if e != nil {
		return e
	}
	n, e := mq.NewServerListener(fd, "", "", nativeSessionLimit, nativeSessionBudget)
	if e == nil {
		e = n.SetCertificate(func(name string) (*tls.Certificate, error) {
			cfg, err := tlsConfig.STDConfig()
			if err != nil {
				return nil, err
			}
			if name == "" {
				name = h.options.TLS.ServerName
			}
			if cfg.GetCertificate != nil {
				return cfg.GetCertificate(&tls.ClientHelloInfo{
					ServerName:        name,
					SupportedVersions: []uint16{tls.VersionTLS13},
				})
			}
			if len(cfg.Certificates) == 0 {
				return nil, errors.New("missing TLS certificate")
			}
			return &cfg.Certificates[0], nil
		})
		if e != nil {
			n.Close()
		}
	}
	if e != nil {
		return e
	}
	opts, e := mq.ProxyOptions(h.options.QUICOptions)
	if e != nil {
		n.Close()
		return e
	}
	if e = opts.SetBBRProfile(h.options.BBRProfile); e != nil {
		n.Close()
		return e
	}
	if e = n.ConfigureOptions(opts); e != nil {
		n.Close()
		return e
	}
	if h.tuic != nil {
		if e = n.ConfigureTUIC(h.tuic.alpn, h.tuic.cc); e != nil {
			n.Close()
			return e
		}
		if h.tuic.early {
			if e = n.EnableTUICEarlyData(); e != nil {
				n.Close()
				return e
			}
		}
	}
	if o := h.options.Obfs; o != nil {
		if e = n.ConfigureObfs(o.Password, o.Type == "gecko", o.GeckoOptions.MinPacketSize, o.GeckoOptions.MaxPacketSize); e != nil {
			n.Close()
			return e
		}
	}
	w, e := mq.NewServerWake()
	if e != nil {
		n.Close()
		return e
	}
	h.mu.Lock()
	h.native = n
	h.wake = w
	h.mu.Unlock()
	scope.Add(h.closeNative)
	if h.realmServer != nil {
		punchConn := realm.NewPunchPacketConn(udp)
		h.mu.Lock()
		n.SetRealmInterceptor(punchConn)
		h.mu.Unlock()
		h.realmServer.Start(
			h.ctx, punchConn, realm.NewSocketTransport(udp))
	}

	h.logger.Info("native ", h.Type(), " inbound enabled (ngtcp2)")
	go h.loop()
	return nil
}
func (h *Inbound) closeNative() error {
	if h.realmServer != nil {
		if err := h.realmServer.Close(); err != nil {
			h.logger.Warn("close Realm: ", err)
		}
	}

	h.mu.Lock()
	if h.native == nil {
		h.mu.Unlock()
		return nil
	}
	h.stopping = true
	h.signalLocked()
	h.mu.Unlock()
	<-h.done
	return nil
}
func (h *Inbound) notifyLocked() { close(h.changed); h.changed = make(chan struct{}) }
func (h *Inbound) signalLocked() {
	h.notifyLocked()
	if h.wake != nil {
		h.wake.Signal()
	}
}
func (h *Inbound) forgetLocked(s *nativeSession) {
	s.dead = true
	for _, p := range s.packets {
		p.closeLocked()
	}
	delete(h.sessions, s.id)
}
func (h *Inbound) dropLocked(s *nativeSession) {
	if !s.dead {
		s.handle.Drop()
		h.forgetLocked(s)
	}
}
func (h *Inbound) UpdateUsers(users []option.Hysteria2User) error {
	next := make(map[[32]byte]string, len(users))
	for _, u := range users {
		if u.Password == "" || len(u.Password) > 1024 || strings.IndexByte(u.Password, 0) >= 0 {
			return errors.New("invalid Hysteria2 user password")
		}
		k := sha256.Sum256([]byte(u.Password))
		if _, ok := next[k]; ok {
			return errors.New("duplicate Hysteria2 password")
		}
		next[k] = u.Name
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.users = next
	for _, s := range h.sessions {
		if s.authorized {
			user, ok := next[s.credential]
			if !ok || user != s.user {
				h.dropLocked(s)
			}
		}
	}
	h.signalLocked()
	return nil
}
func (h *Inbound) KickUser(user string) usersession.Result {
	h.mu.Lock()
	defer h.mu.Unlock()
	var result usersession.Result
	if user != "" {
		for _, s := range h.sessions {
			if s.authorized && s.user == user {
				h.dropLocked(s)
				result.Cut++
			}
		}
	}
	h.signalLocked()
	return result
}
func (h *Inbound) InterfaceUpdated(context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.sessions {
		h.dropLocked(s)
	}
	h.signalLocked()
}
func (h *Inbound) loop() {
	h.mu.Lock()
	defer func() {
		h.stopping = true
		for _, s := range h.sessions {
			h.forgetLocked(s)
		}
		h.native.Close()
		h.native = nil
		h.wake.Close()
		h.wake = nil
		h.notifyLocked()
		h.mu.Unlock()
		close(h.done)
	}()
	for !h.stopping {
		if _, e := h.native.Step(); e != nil {
			h.logger.Error("native QUIC listener: ", e)
			return
		}
		for _, s := range h.sessions {
			s.seen = false
		}
		dirty := false
		now := time.Now()
		if e := h.native.Visit(func(handle mq.ServerSession) error {
			id := handle.ID()
			s := h.sessions[id]
			if s == nil {
				peer, e := handle.PeerAddr()
				if e != nil {
					handle.Drop()
					dirty = true
					return nil
				}
				s = &nativeSession{owner: h, id: id, peer: peer, requests: make(map[int64]*mq.ServerTCPRequest), packets: make(map[uint32]*nativePacketConn)}
				if h.tuic != nil {
					s.deadline = now.Add(h.tuic.authTimeout)
				}
				h.sessions[id] = s
			}
			s.handle = handle
			s.seen = true
			changed, e := h.visitLocked(s, now)
			dirty = dirty || changed
			if e != nil {
				h.logger.Debug("native QUIC session: ", e)
				h.dropLocked(s)
				dirty = true
			}
			return nil
		}); e != nil {
			h.logger.Error("native QUIC visit: ", e)
			return
		}
		wait, writable := h.native.WaitState()
		for _, s := range h.sessions {
			if !s.seen {
				h.forgetLocked(s)
				continue
			}
			if h.tuic != nil {
				delay := time.Until(s.deadline)
				if delay < 0 {
					delay = 0
				}
				ms := int((delay + time.Millisecond - 1) / time.Millisecond)
				if wait < 0 || ms < wait {
					wait = ms
				}
			}
			for _, p := range s.packets {
				p.rasm.Expire(uint64(now.UnixMilli()))
				expires := p.last.Add(h.udpTimeout)
				if !now.Before(expires) {
					p.closeLocked()
					continue
				}
				delay := time.Until(expires)
				if delay > 5*time.Second {
					delay = 5 * time.Second
				}
				ms := int((delay + time.Millisecond - 1) / time.Millisecond)
				if wait < 0 || ms < wait {
					wait = ms
				}
			}
		}
		h.notifyLocked()
		if dirty {
			wait = 0
		}
		h.mu.Unlock()
		e := h.native.Poll(h.wake, wait, writable)
		h.mu.Lock()
		if e != nil {
			h.logger.Error("native QUIC poll: ", e)
			return
		}
	}
}
func (h *Inbound) metadata(s *nativeSession, dst M.Socksaddr) adapter.InboundContext {
	return adapter.InboundContext{Inbound: h.Tag(), InboundType: h.Type(), InboundDetour: h.options.ListenOptions.Detour,
		OriginDestination: h.listener.UDPAddr(), Source: M.SocksaddrFromNet(s.peer), Destination: dst, User: s.user}
}
func (h *Inbound) visitLocked(s *nativeSession, now time.Time) (bool, error) {
	dirty := false
	if h.tuic != nil {
		return h.visitTUIC(s, now)
	}
	if !s.authorized {
		pass, pending, e := s.handle.AuthRequest()
		if !pending {
			return false, e
		}
		key := sha256.Sum256([]byte(pass))
		user, ok := h.users[key]
		allow := e == nil && ok
		if e = s.handle.ReplyAuth(allow, true, h.tx, h.rx, h.options.IgnoreClientBandwidth); e != nil {
			return false, e
		}
		if !s.handle.Authenticated() {
			return true, nil
		}
		s.authorized = true
		s.user = user
		s.credential = key
		dirty = true
		if h.options.BrutalDebug {
			h.logger.Info("native Hysteria2 server Brutal rate: ", s.handle.BrutalRate())
		}
	}
	for {
		id, ok, e := s.handle.NextStream()
		if e != nil {
			return dirty, e
		}
		if !ok {
			break
		}
		s.requests[id] = new(mq.ServerTCPRequest)
	}
	for id, req := range s.requests {
		address, ready, e := s.handle.ReadRequest(id, req)
		if e != nil {
			_ = s.handle.Abort(id, 0)
			delete(s.requests, id)
			dirty = true
			continue
		}
		if !ready {
			continue
		}
		delete(s.requests, id)
		dirty = true
		dst := M.ParseSocksaddr(address)
		if !dst.IsValid() || dst.Port == 0 {
			_ = s.handle.Abort(id, 0)
			continue
		}
		conn := &nativeStreamConn{s: s, id: id}
		metadata := h.metadata(s, dst)
		go h.router.RouteConnectionEx(log.ContextWithNewID(h.ctx), conn, metadata, func(error) { _ = conn.Close() })
	}
	for i := 0; i < 256; i++ {
		var frame [2048]byte
		n, e := s.handle.ReceiveDatagram(frame[:])
		if e != nil {
			return dirty, e
		}
		if n == 0 {
			break
		}
		view, e := mq.ParseHysteria2Datagram(frame[:n])
		if e != nil {
			continue
		}
		dst := M.ParseSocksaddr(view.Address)
		if !dst.IsValid() || dst.Port == 0 {
			continue
		}
		p := s.packets[view.ID]
		if p == nil {
			if len(s.packets) >= nativeUDPAssociations {
				continue
			}
			p = &nativePacketConn{s: s, id: view.ID, last: now}
			s.packets[view.ID] = p
		}
		p.last = now
		data := view.Data
		if view.Count > 1 {
			p.rasm.Expire(uint64(now.UnixMilli()))
			var complete bool
			data, complete = p.rasm.Feed(frame[:n], uint64(now.UnixMilli()))
			if !complete {
				continue
			}
		} else {
			data = append([]byte(nil), data...)
		}
		if len(data) > 65507 || len(p.queue) >= 32 || h.queueBytes+len(data) > nativeQueueLimit {
			continue
		}
		p.queue = append(p.queue, nativePacket{data: data, destination: dst})
		h.queueBytes += len(data)
		if !p.started {
			p.started = true
			metadata := h.metadata(s, dst)
			go h.router.RoutePacketConnectionEx(log.ContextWithNewID(h.ctx), p, metadata, func(error) { _ = p.Close() })
		}
		if i == 255 {
			dirty = true
		}
	}
	return dirty, nil
}

// NativeServerActive reports the actual initialized native listener.
func (h *Inbound) NativeServerActive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.native != nil && !h.stopping
}
