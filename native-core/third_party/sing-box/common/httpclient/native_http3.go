package httpclient

import (
	"errors"
	"net/http"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

var (
	ErrNativeH3NoCachedConn  = errors.New("no cached HTTP/3 connection")
	ErrNativeH3NoMoreStreams = errors.New("HTTP/3 stream limit reached")
)

type NativeHTTP3Transport interface {
	http.RoundTripper
	RoundTripCached(*http.Request) (*http.Response, error)
	CloseIdleConnections()
	Close() error
}

type NativeHTTP3Factory func(
	N.Dialer,
	tls.Config,
	option.QUICOptions,
) (NativeHTTP3Transport, error)

var nativeHTTP3Factory NativeHTTP3Factory

// RegisterNativeHTTP3 must be called during initialization.
func RegisterNativeHTTP3(factory NativeHTTP3Factory) {
	nativeHTTP3Factory = factory
}

func NewNativeHTTP3(
	dialer N.Dialer,
	config tls.Config,
	options option.QUICOptions,
) (NativeHTTP3Transport, error) {
	if nativeHTTP3Factory == nil {
		return nil, errors.New("native HTTP/3 transport not registered")
	}
	return nativeHTTP3Factory(dialer, config, options)
}
