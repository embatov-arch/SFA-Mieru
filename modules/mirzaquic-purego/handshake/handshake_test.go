package handshake

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	mathrand "math/rand"
	"mirzaquic/purego/wire"
	"testing"
	"time"
)

func mustParam(t *testing.T, id, v uint64) Parameter {
	t.Helper()
	p, e := UintParameter(id, v)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestParameters(t *testing.T) {
	p := Parameters{{InitialSourceCID, []byte("client")}, mustParam(t, MaxUDPPayloadSize, 1452), mustParam(t, MaxDatagramFrameSize, 1400), {0x173e, []byte{7, 8}}}
	b, e := p.Marshal(false)
	if e != nil {
		t.Fatal(e)
	}
	got, e := ParseParameters(b, false)
	if e != nil {
		t.Fatal(e)
	}
	if v, _ := got.Numeric(MaxUDPPayloadSize); v != 1452 {
		t.Fatal(v)
	}
	if v, _ := got.Numeric(MaxAckDelay); v != 25 {
		t.Fatal(v)
	}
	if e := got.ValidateIDs(false, PeerIDs{InitialSource: []byte("client")}); e != nil {
		t.Fatal(e)
	}
	if e := got.ValidateIDs(false, PeerIDs{InitialSource: []byte("wrong")}); e == nil {
		t.Fatal("wrong CID accepted")
	}
	for _, x := range []Parameter{mustParam(t, MaxUDPPayloadSize, 1199), mustParam(t, AckDelayExponent, 21), mustParam(t, MaxAckDelay, 16384), mustParam(t, InitialMaxStreamsUni, (1<<60)+1), mustParam(t, ActiveCIDLimit, 1), {OriginalDestinationCID, []byte{1}}, {DisableActiveMigration, []byte{0}}, {InitialSourceCID, []byte{1}}} {
		if _, e := (Parameters{{InitialSourceCID, []byte("c")}, x}).Marshal(false); e == nil {
			t.Fatalf("invalid parameter %#x accepted", x.ID)
		}
	}
	if _, e := ParseParameters(append(append([]byte(nil), b...), b...), false); e == nil {
		t.Fatal("duplicate accepted")
	}
	if _, e := ParseParameters(b[:len(b)-1], false); e == nil {
		t.Fatal("truncated accepted")
	}
	s := Parameters{{InitialSourceCID, []byte("s")}, {OriginalDestinationCID, []byte("o")}, {RetrySourceCID, []byte("r")}}
	if e := s.Validate(true); e != nil {
		t.Fatal(e)
	}
	if e := s.ValidateIDs(true, PeerIDs{InitialSource: []byte("s"), OriginalDestination: []byte("o")}); e == nil {
		t.Fatal("unexpected Retry accepted")
	}
	if e := s.ValidateIDs(true, PeerIDs{InitialSource: []byte("s"), OriginalDestination: []byte("o"), RetrySource: []byte("r"), Retried: true}); e != nil {
		t.Fatal(e)
	}
}
func TestCryptoReassembly(t *testing.T) {
	input := make([]byte, 4096)
	mathrand.New(mathrand.NewSource(2)).Read(input)
	for seed := int64(0); seed < 100; seed++ {
		r := NewCryptoRX(8192)
		var got []byte
		consume := func(b []byte) error { got = append(got, b...); return nil }
		rng := mathrand.New(mathrand.NewSource(seed))
		for _, i := range rng.Perm(128) {
			off := i * 32
			end := off + 48
			if end > len(input) {
				end = len(input)
			}
			for j := 0; j < 2; j++ {
				if e := r.Push(uint64(off), input[off:end], consume); e != nil {
					t.Fatal(e)
				}
			}
		}
		if !bytes.Equal(got, input) || r.Offset() != 4096 || len(r.fragments) != 0 {
			t.Fatalf("seed %d len %d offset %d", seed, len(got), r.Offset())
		}
	}
	r := NewCryptoRX(8)
	if e := r.Push(8, []byte{1}, func([]byte) error { return nil }); e == nil {
		t.Fatal("window exceeded accepted")
	}
}
func tlsConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "quic.test"}, DNSNames: []string{"quic.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{ServerName: "quic.test", RootCAs: roots, NextProtos: []string{"perf"}}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"perf"}}
}

type flight struct {
	level  tls.QUICEncryptionLevel
	offset uint64
	data   []byte
}

func runHandshake(t *testing.T, wrongCID bool) (*Driver, *Driver, error) {
	t.Helper()
	cc, sc := tlsConfigs(t)
	var toClient, toServer []flight
	queue := func(q *[]flight) EmitCrypto {
		return func(l tls.QUICEncryptionLevel, o uint64, b []byte) error {
			*q = append(*q, flight{l, o, bytes.Clone(b)})
			return nil
		}
	}
	cid, sid, od := []byte("client"), []byte("server"), []byte("original")
	expect := sid
	if wrongCID {
		expect = []byte("wrong")
	}
	c, e := NewDriver(cc, false, Parameters{{InitialSourceCID, cid}, mustParam(t, MaxDatagramFrameSize, 1400)}, PeerIDs{InitialSource: expect, OriginalDestination: od}, 65536, queue(&toServer))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	s, e := NewDriver(sc, true, Parameters{{InitialSourceCID, sid}, {OriginalDestinationCID, od}, mustParam(t, MaxDatagramFrameSize, 1300)}, PeerIDs{InitialSource: cid}, 65536, queue(&toClient))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e := s.Start(ctx); e != nil {
		return c, s, e
	}
	if e := c.Start(ctx); e != nil {
		return c, s, e
	}
	deliver := func(q *[]flight, d *Driver) error {
		fs := *q
		*q = nil
		for _, f := range fs {
			n := len(f.data) / 2
			if e := d.Receive(f.level, f.offset+uint64(n), f.data[n:]); e != nil {
				return e
			}
			if e := d.Receive(f.level, f.offset, f.data[:n]); e != nil {
				return e
			}
			if e := d.Receive(f.level, f.offset, f.data); e != nil {
				return e
			}
		}
		return nil
	}
	for i := 0; i < 20; i++ {
		if e := deliver(&toServer, s); e != nil {
			return c, s, e
		}
		if e := deliver(&toClient, c); e != nil {
			return c, s, e
		}
		if c.Done() && s.Done() {
			return c, s, nil
		}
		if len(toClient)+len(toServer) == 0 {
			break
		}
	}
	t.Fatal("handshake stalled")
	return c, s, nil
}
func TestTLSHandshake(t *testing.T) {
	c, s, e := runHandshake(t, false)
	if e != nil {
		t.Fatal(e)
	}
	if c.ConnectionState().NegotiatedProtocol != "perf" || !c.ConnectionState().HandshakeComplete || !s.Done() {
		t.Fatal("TLS not complete")
	}
	if v, _ := c.PeerParameters().Numeric(MaxDatagramFrameSize); v != 1300 {
		t.Fatal(v)
	}
	level := tls.QUICEncryptionLevelApplication
	for _, pair := range [][2]*Driver{{c, s}, {s, c}} {
		w, r := pair[0].WriteKeys(level), pair[1].ReadKeys(level)
		if w == nil || r == nil {
			t.Fatal("missing application keys")
		}
		data := []byte("actual TLS application secret test")
		b, off, e := wire.AppendHeader(make([]byte, 0, 256), wire.Short, []byte("cid"), nil, nil, 1, 2, len(data))
		if e != nil {
			t.Fatal(e)
		}
		b = append(b, data...)
		b, e = w.Seal(b, off, 1)
		if e != nil {
			t.Fatal(e)
		}
		plain, pn, e := r.Open(b, off, -1)
		if e != nil || pn != 1 || !bytes.Equal(plain, data) {
			t.Fatalf("key mismatch %d %v", pn, e)
		}
	}
}
func TestTLSRejectsWrongCID(t *testing.T) {
	c, _, e := runHandshake(t, true)
	if e == nil || c.Done() {
		t.Fatal("wrong peer CID accepted")
	}
}
