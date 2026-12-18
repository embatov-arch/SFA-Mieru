//go:build linux && with_ngtcp2 && cgo

package tuicnative

import (
	"context"
	"errors"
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
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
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
func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TUICOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	t := options.TLS
	if e:=validateNativeOptions(t, options.QUICOptions);e!=nil{return nil,e}
	if options.UDPRelayMode != "" && options.UDPRelayMode != "native" && options.UDPRelayMode != "quic" {
		return nil, errors.New("mirzaquic: unknown UDP relay mode")
	}
	if options.UDPOverStream && options.UDPRelayMode != "" {
		return nil, errors.New("udp_over_stream conflicts with udp_relay_mode")
	}
	cc := mq.BBR
	switch options.CongestionControl {
	case "", "bbr":
	case "cubic":
		cc = mq.Cubic
	case "new_reno":
		cc = mq.Reno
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
	if host == "" {
		return nil, errors.New("mirzaquic: missing server address")
	}
	ca := t.CertificatePath
	if ca == "" {
		ca = mirzaDefaultCA()
	}
	if _, e := os.Stat(ca); e != nil {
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
    client.quicOptions, _ = mq.ProxyOptions(options.QUICOptions) // validated above
	if options.ZeroRTTHandshake {client.ticket=new(mq.TUICResumption)}
	client.insecure = t.Insecure
	client.streamRelay = options.UDPRelayMode == "quic"
	logger.Info("mirzaquic native TUIC outbound enabled (ngtcp2)")
	return &Outbound{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeTUIC, tag, options.Network.Build(), options.DialerOptions), logger: logger, client: client, udpStream: options.UDPOverStream}, nil
}

func validateNativeOptions(t *option.OutboundTLSOptions,q option.QUICOptions) error {copyTLS:=*t;copyTLS.Insecure=false;return mq.ValidateOptions(&copyTLS,q)}
