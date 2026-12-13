//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	mq "mirzaquic/purego/congestion"
)

// This is the interface already used by the original sing-box Outbound.
type tuicOutboundClient interface {
	DialConn(context.Context, M.Socksaddr) (net.Conn, error)
	ListenPacket(context.Context) (net.PacketConn, error)
	CloseWithError(error) error
	SetKeepIdleConnections(bool)
	CloseIdleConnections()
}

// The experimental binary never silently falls back to quic-go, or ignores
// an unsupported TLS option. The original source and binary are separate.
func NewMirzaOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TUICOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	t := options.TLS
	raw, e := json.Marshal(t)
	if e != nil {
		return nil, e
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(raw, &fields); e != nil {
		return nil, e
	}
	var defaultTLS map[string]json.RawMessage
	defaultRaw, e := json.Marshal(option.OutboundTLSOptions{})
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(defaultRaw, &defaultTLS); e != nil {
		return nil, e
	}
	for key, v := range fields {
		switch key {
		case "enabled", "server_name", "certificate_path", "alpn":
			continue
		}
		if string(v) == string(defaultTLS[key]) {
			continue
		}
		switch string(v) {
		case "false", "null", "\"\"", "0", "[]", "{}":
			continue
		}
		return nil, fmt.Errorf("mirzaquic: TLS option %s not yet supported in this integration build", key)
	}
	if options.UDPRelayMode != "" && options.UDPRelayMode != "native" {
		return nil, errors.New("mirzaquic: use native DATAGRAM relay in this build")
	}
	if options.ZeroRTTHandshake {
		return nil, errors.New("mirzaquic: 0-RTT not implemented")
	}
	if options.UDPOverStream && options.UDPRelayMode != "" {
		return nil, errors.New("udp_over_stream conflicts with udp_relay_mode")
	}
	// Do not silently discard configured QUIC overrides. Defaults use the
	// validated adaptive engine, not a second set of wrapper windows.
	raw, e = json.Marshal(options.QUICOptions)
	if e != nil {
		return nil, e
	}
	fields = map[string]json.RawMessage{}
	if e = json.Unmarshal(raw, &fields); e != nil {
		return nil, e
	}
	var defaultQUIC map[string]json.RawMessage
	defaultRaw, e = json.Marshal(option.QUICOptions{})
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(defaultRaw, &defaultQUIC); e != nil {
		return nil, e
	}
	for k, v := range fields {
		if string(v) == string(defaultQUIC[k]) {
			continue
		}
		switch string(v) {
		case "false", "null", "\"\"", "0", "[]", "{}":
			continue
		}
		return nil, fmt.Errorf("mirzaquic: QUIC override %s not wired in this integration build", k)
	}
	cc := mq.BBRAlgorithm
	switch options.CongestionControl {
	case "", "bbr":
	case "cubic":
		cc = mq.CubicAlgorithm
	case "new_reno":
		cc = mq.RenoAlgorithm
	default:
		return nil, errors.New("unknown congestion controller")
	}
	alpn := "h3"
	if len(t.ALPN) > 0 {
		if len(t.ALPN) != 1 {
			return nil, errors.New("mirzaquic: exactly one ALPN supported in this build")
		}
		alpn = t.ALPN[0]
	}
	host := t.ServerName
	if host == "" {
		host = options.Server
	}
	if net.ParseIP(host) != nil || host == "" {
		return nil, errors.New("mirzaquic: use a verified DNS server_name in this build")
	}
	ca := t.CertificatePath
	if ca == "" {
		ca = mirzaDefaultCA()
	}
	if _, e = os.Stat(ca); e != nil {
		return nil, e
	}
	user, e := uuid.FromString(options.UUID)
	if e != nil {
		return nil, e
	}
	d, e := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if e != nil {
		return nil, e
	}
	client := newMirzaClient(ctx, d, options.ServerOptions.Build(), ca, host, alpn, cc, [16]byte(user), options.Password, time.Duration(options.Heartbeat))
	logger.Info("MirzaQUIC Pure Go TUIC outbound enabled")
	return &Outbound{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeTUIC, tag, options.Network.Build(), options.DialerOptions), logger: logger, client: client, udpStream: options.UDPOverStream}, nil
}
