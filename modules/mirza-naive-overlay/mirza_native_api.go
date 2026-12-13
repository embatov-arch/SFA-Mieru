package naive

import (
	"context"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"io"
	"net"
)

// A protocol adapter, not another transport. Non-native builds use the
// original Naive HTTP/2 and HTTP/3 implementations unchanged.
type nativeNaiveClient interface {
	Start() error
	Close() error
	CloseAllConnections()
	Dial(context.Context, M.Socksaddr) (net.Conn, error)
}
type nativeNaiveConfig struct {
	ctx                                   context.Context
	dialer                                N.Dialer
	server                                M.Socksaddr
	serverName, user, password, roots, cc string
	extra                                 map[string]string
	echEnabled                            bool
	ech                                   []byte
	concurrency                           int
	streamWin, connWin                    uint64
}

var newNativeNaiveClient func(nativeNaiveConfig) (nativeNaiveClient, error)
var startNativeNaiveServer func(*Inbound) (io.Closer, error)
