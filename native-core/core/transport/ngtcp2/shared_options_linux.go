//go:build linux && with_ngtcp2 && cgo

package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"

	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/unix"
)

// Shared UDP descriptor and TLS options for all native QUIC clients.
func ConnectedUDPFile(raw net.Conn) (*os.File, error) {
	var v any = raw
	for v != nil {
		if sc, ok := v.(syscall.Conn); ok {
			r, e := sc.SyscallConn()
			if e != nil {
				return nil, e
			}
			var fd int = -1
			var dupErr error
			e = r.Control(func(n uintptr) { fd, dupErr = unix.FcntlInt(n, unix.F_DUPFD_CLOEXEC, 0) })
			if e != nil {
				if fd >= 0 {
					_ = unix.Close(fd)
				}
				return nil, e
			}
			if dupErr != nil {
				return nil, dupErr
			}
			if fd < 0 {
				return nil, errors.New("mirzaquic: no socket descriptor")
			}
			typ, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
			if e != nil || typ != unix.SOCK_DGRAM {
				_ = unix.Close(fd)
				return nil, errors.New("mirzaquic: dialer did not provide a datagram socket")
			}
			if _, e = unix.Getpeername(fd); e != nil {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("mirzaquic: connected UDP socket required: %w", e)
			}
			return os.NewFile(uintptr(fd), "mirzaquic-udp"), nil
		}
		switch x := v.(type) {
		case interface{ Upstream() any }:
			v = x.Upstream()
		case interface{ UpstreamReader() io.Reader }:
			v = x.UpstreamReader()
		default:
			return nil, fmt.Errorf("mirzaquic: cannot extract UDP socket from %T", v)
		}
	}
	return nil, errors.New("mirzaquic: nil socket")
}

func DefaultCA() string {
	if runtime.GOOS == "android" {
		for _, dir := range []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
		} {
			if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
				return dir
			}
		}
		return "/system/etc/security/cacerts"
	}
	return "/etc/ssl/certs/ca-certificates.crt"
}

func ValidateOptions(t *option.OutboundTLSOptions, q option.QUICOptions) error {
	raw, e := json.Marshal(t)
	if e != nil {
		return e
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(raw, &fields); e != nil {
		return e
	}
	var defaultTLS map[string]json.RawMessage
	defaultRaw, e := json.Marshal(option.OutboundTLSOptions{})
	if e != nil {
		return e
	}
	if e = json.Unmarshal(defaultRaw, &defaultTLS); e != nil {
		return e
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
		return fmt.Errorf("mirzaquic: TLS option %s not yet supported in this integration build", key)
	}
	_, err := ProxyOptions(q)
	return err
}

type Options struct {
	idle, keep, stream, connection, streams uint64
	packet                                  uint16
	fixed                                   bool
	profile                                 int
}

func ProxyOptions(q option.QUICOptions) (Options, error) {
	if q.IdleTimeout < 0 || q.KeepAlivePeriod < 0 || q.MaxConcurrentStreams < 0 ||
		(q.InitialPacketSize != 0 && (q.InitialPacketSize < 1200 || q.InitialPacketSize > 1452)) {
		return Options{}, errors.New("invalid native QUIC timeout, stream count or packet size")
	}
	return Options{uint64(q.IdleTimeout), uint64(q.KeepAlivePeriod), q.StreamReceiveWindow.Value(), q.ConnectionReceiveWindow.Value(), uint64(q.MaxConcurrentStreams), uint16(q.InitialPacketSize), q.DisablePathMTUDiscovery, 0}, nil
}

func (o *Options) SetBBRProfile(name string) error {
	switch name {
	case "", "standard":
		o.profile = 0
	case "conservative":
		o.profile = 1
	case "aggressive":
		o.profile = 2
	default:
		return fmt.Errorf("unknown BBR profile %q", name)
	}
	return nil
}
