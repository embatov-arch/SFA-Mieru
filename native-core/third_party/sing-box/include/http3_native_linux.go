//go:build linux && cgo && with_ngtcp2 && with_quic

package include

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"

	H "github.com/sagernet/sing-box/common/httpclient"
	T "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	Q "github.com/sagernet/sing-box/transport/ngtcp2"
)

type nativeHTTP3Client struct {
	*Q.HTTP3Client
}

func (c *nativeHTTP3Client) RoundTripCached(
	req *http.Request,
) (*http.Response, error) {
	response, err := c.HTTP3Client.RoundTripCached(req)
	if errors.Is(err, Q.ErrHTTP3NoCachedConn) {
		err = H.ErrNativeH3NoCachedConn
	}
	return response, err
}

func newNativeHTTP3Client(
	dialer N.Dialer,
	base T.Config,
	options option.QUICOptions,
) (H.NativeHTTP3Transport, error) {
	opts, err := Q.ProxyOptions(options)
	if err != nil {
		return nil, err
	}

	client := Q.NewHTTP3Client(
		func(ctx context.Context, addr string) (*Q.EventConn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			config := &tls.Config{
				ServerName: host,
				NextProtos: []string{"h3"},
			}

			if base != nil {
				cloned := base.Clone()
				if cloned.ServerName() == "" {
					cloned.SetServerName(host)
				}

				cloned.SetNextProtos([]string{"h3"})

				config, err = cloned.STDConfig()
				if err != nil {
					return nil, err
				}

				config = config.Clone()

				if resolver, ok := cloned.(interface {
					ResolveNativeECH(context.Context) ([]byte, error)
				}); ok {
					config.EncryptedClientHelloConfigList, err =
						resolver.ResolveNativeECH(ctx)
					if err != nil {
						return nil, err
					}
				}

				if timeout := cloned.HandshakeTimeout(); timeout > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, timeout)
					defer cancel()
				}
			}

			raw, err := dialer.DialContext(
				ctx, N.NetworkUDP, M.ParseSocksaddr(addr),
			)
			if err != nil {
				return nil, err
			}

			file, err := Q.ConnectedUDPFile(raw)
			cleanup := func() { raw.Close() }

			if err != nil {
				file, cleanup, err = Q.BridgeUDP(raw)
				if err != nil {
					raw.Close()
					return nil, err
				}
			}

			conn, err := Q.DialHTTP3Verified(
				ctx, file, config, opts,
			)
			if err != nil {
				cleanup()
				return nil, err
			}

			go func() {
				<-conn.Done()
				cleanup()
			}()

			return conn, nil
		},
	)

	return &nativeHTTP3Client{client}, nil
}

func init() {
	H.RegisterNativeHTTP3(newNativeHTTP3Client)
}
