package handshake

import (
	"context"
	"crypto/tls"
	"fmt"
	"mirzaquic/purego/wire"
)

// EmitCrypto receives borrowed TLS bytes. The connection's retransmission
// owner must retain them before return. No separate outgoing TLS queue here.
type EmitCrypto func(level tls.QUICEncryptionLevel, offset uint64, data []byte) error

type Driver struct {
	conn          *tls.QUICConn
	server        bool
	ids           PeerIDs
	emit          EmitCrypto
	rx            [4]CryptoRX
	tx            [4]uint64
	read, write   [4]*wire.Keys
	application   *wire.KeyPhases
	peer          Parameters
	done, started bool
	failed        error
}

func NewDriver(config *tls.Config, server bool, local Parameters, peerIDs PeerIDs, cryptoWindow uint64, emit EmitCrypto) (*Driver, error) {
	if config == nil || emit == nil || cryptoWindow == 0 || cryptoWindow > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	b, e := local.Marshal(server)
	if e != nil {
		return nil, e
	}
	cfg := config.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	// Resumption/0-RTT require packet-layer state, not implemented in this stage.
	cfg.SessionTicketsDisabled = true
	cfg.ClientSessionCache = nil
	qc := &tls.QUICConfig{TLSConfig: cfg}
	d := &Driver{server: server, ids: peerIDs, emit: emit}
	if server {
		d.conn = tls.QUICServer(qc)
	} else {
		d.conn = tls.QUICClient(qc)
	}
	d.conn.SetTransportParameters(b)
	for i := range d.rx {
		d.rx[i] = NewCryptoRX(cryptoWindow)
	}
	return d, nil
}
func validLevel(l tls.QUICEncryptionLevel) bool {
	return l == tls.QUICEncryptionLevelInitial || l == tls.QUICEncryptionLevelHandshake || l == tls.QUICEncryptionLevelApplication
}
func (d *Driver) Start(ctx context.Context) error {
	if d.started {
		return wire.ErrInvalid
	}
	d.started = true
	if e := d.conn.Start(ctx); e != nil {
		d.failed = e
		return e
	}
	d.failed = d.drain()
	return d.failed
}
func (d *Driver) Receive(level tls.QUICEncryptionLevel, offset uint64, data []byte) error {
	if d.failed != nil {
		return d.failed
	}
	if !d.started || !validLevel(level) {
		return wire.ErrInvalid
	}
	d.failed = d.rx[int(level)].Push(offset, data, func(b []byte) error {
		if e := d.conn.HandleData(level, b); e != nil {
			return e
		}
		return d.drain()
	})
	return d.failed
}
func (d *Driver) drain() error {
	for {
		ev := d.conn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			if !validLevel(ev.Level) || ev.Level == tls.QUICEncryptionLevelInitial {
				return wire.ErrInvalid
			}
			if ev.Level == tls.QUICEncryptionLevelApplication && d.application != nil {
				return wire.ErrInvalid
			}
			k, e := wire.NewKeys(wire.Suite(ev.Suite), ev.Data)
			if e != nil {
				return fmt.Errorf("TLS suite %#x: %w", ev.Suite, e)
			}
			if ev.Kind == tls.QUICSetReadSecret {
				d.read[int(ev.Level)] = k
			} else {
				d.write[int(ev.Level)] = k
			}
			if ev.Level == tls.QUICEncryptionLevelApplication {
				i := int(ev.Level)
				if d.read[i] != nil && d.write[i] != nil {
					if d.application != nil {
						return wire.ErrInvalid
					}
					d.application, e = wire.NewKeyPhases(d.read[i], d.write[i])
					if e != nil {
						return e
					}
					d.read[i], d.write[i] = nil, nil
				}
			}
		case tls.QUICWriteData:
			if !validLevel(ev.Level) {
				return wire.ErrInvalid
			}
			i := int(ev.Level)
			if uint64(len(ev.Data)) > wire.MaxVarint-d.tx[i] {
				return wire.ErrInvalid
			}
			if e := d.emit(ev.Level, d.tx[i], ev.Data); e != nil {
				return e
			}
			d.tx[i] += uint64(len(ev.Data))
		case tls.QUICTransportParameters:
			p, e := ParseParameters(ev.Data, !d.server)
			if e != nil {
				return e
			}
			if e = p.ValidateIDs(!d.server, d.ids); e != nil {
				return e
			}
			d.peer = p
		case tls.QUICHandshakeDone:
			if d.peer == nil {
				return fmt.Errorf("missing peer transport parameters")
			}
			d.done = true
		case tls.QUICTransportParametersRequired:
			return fmt.Errorf("transport parameters not configured")
		default:
			return fmt.Errorf("unsupported TLS event %v", ev.Kind)
		}
	}
}

// BindPeerInitialSource is called after packet-layer authentication of the
// first server Initial, before delivering its CRYPTO bytes to TLS.
// A QUIC Initial is protected with publicly derivable keys; peer identity is
// established later by TLS certificate verification, not by Initial AEAD.
func (d *Driver) BindPeerInitialSource(cid []byte) error {
	if d.server || d.peer != nil || d.done || d.ids.InitialSource != nil || len(cid) > 20 {
		return wire.ErrInvalid
	}
	d.ids.InitialSource = append([]byte{}, cid...)
	return nil
}

// DiscardLevel releases the TLS driver's packet keys and CRYPTO gap storage.
// TLS itself retains its internal handshake state until Close.
func (d *Driver) DiscardLevel(l tls.QUICEncryptionLevel) {
	if l == tls.QUICEncryptionLevelInitial || l == tls.QUICEncryptionLevelHandshake {
		d.read[int(l)], d.write[int(l)] = nil, nil
		d.rx[int(l)] = CryptoRX{}
	}
}
func (d *Driver) Done() bool { return d.done && d.failed == nil }
func (d *Driver) ReadKeys(l tls.QUICEncryptionLevel) *wire.Keys {
	if !validLevel(l) {
		return nil
	}
	if l == tls.QUICEncryptionLevelApplication && d.application != nil {
		return d.application.Read()
	}
	return d.read[int(l)]
}
func (d *Driver) WriteKeys(l tls.QUICEncryptionLevel) *wire.Keys {
	if !validLevel(l) {
		return nil
	}
	if l == tls.QUICEncryptionLevelApplication && d.application != nil {
		return d.application.Write()
	}
	return d.write[int(l)]
}

func (d *Driver) ApplicationKeys() *wire.KeyPhases { return d.application }

// PeerParameters is borrowed and must not be modified; only available after TLS completes.
func (d *Driver) PeerParameters() Parameters {
	if !d.Done() {
		return nil
	}
	return d.peer
}
func (d *Driver) ConnectionState() tls.ConnectionState { return d.conn.ConnectionState() }
func (d *Driver) Close() error                         { return d.conn.Close() }
