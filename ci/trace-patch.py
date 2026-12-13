#!/usr/bin/env python3
"""Instrument only the disposable CI checkout, never the production modules."""
import json, os, pathlib, shutil, subprocess as sp, sys
ROOT=pathlib.Path(__file__).resolve().parent.parent
SB=ROOT/'sing-box'; D=ROOT/'trace-deps'; D.mkdir(exist_ok=True)
MODS={'sing':'v0.9.7-0.20261206004715-de294b3b5cc2','sing-tun':'v0.9.7-0.20261206005929-95b95fdbf4fc','sing-quic':'v0.7.2-0.20261203141856-2c66a5f5ee95','quic-go':'v0.66.0-sing-box-mod.1.0.20261130042949-65dfae751cb1'}
for m,v in MODS.items():
    name='github.com/sagernet/'+m
    result=json.loads(sp.check_output(['go','mod','download','-json',name+'@'+v],cwd=SB))
    assert result['Version']==v and result['Path']==name,result
    dst=D/m;shutil.copytree(result['Dir'],dst)
    for p in [dst,*dst.rglob('*')]:p.chmod(p.stat().st_mode|0o200)
    sp.check_call(['go','mod','edit','-replace='+name+'='+str(dst)],cwd=SB)
H=D/'sing/common/mqtrace';H.mkdir();shutil.copyfile(ROOT/'ci/trace-helper.go.txt',H/'trace.go')
files={}
def edit(p,a,b,expected=1):
    p=pathlib.Path(p);s=files.get(p,p.read_text());n=s.count(a)
    if n!=expected:raise RuntimeError(f'{p}: expected {expected}, got {n}: {a!r}')
    files[p]=s.replace(a,b)
def imp(p):edit(p,'import (\n','import (\n\t"github.com/sagernet/sing/common/mqtrace"\n')
# TUN actual read, after optional virtio header removal; successful writes.
p=D/'sing-tun/stack_go_io_linux.go';imp(p)
edit(p,'if !o.device.vnetHeader {\n\t\t\tbuffer.Truncate(int(n))','if !o.device.vnetHeader {\n\t\t\tmqtrace.IP(mqtrace.TunRead, packet)\n\t\t\tbuffer.Truncate(int(n))')
edit(p,'meta := goFrameMeta(virtioOptions)','mqtrace.IP(mqtrace.TunRead, payload)\n\t\tmeta := goFrameMeta(virtioOptions)')
edit(p,'func (o *goLinuxIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {\n\treturn o.writePacket(packet, meta)','func (o *goLinuxIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {\n\terr := o.writePacket(packet, meta)\n\tif err == nil { mqtrace.IP(mqtrace.TunWriteOK, packet) }; return err')
edit(p,'errno := o.transmitFrame(segments[:end-index+1], meta)','errno := o.transmitFrame(segments[:end-index+1], meta)\n\t\tif errno == 0 { for j:=index;j<end;j++ {mqtrace.Mark(mqtrace.TunWriteOK,frames[j].payload)} }')
p=D/'sing-tun/stack_go_udp.go';imp(p)
edit(p,'payload := header.UDP(parsed.transport).Payload()','payload := header.UDP(parsed.transport).Payload()\n\tmqtrace.Mark(mqtrace.TunDemux,payload)')
edit(p,'func (w *GoPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {','func (w *GoPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {\n\tmqtrace.Mark(mqtrace.TunWriteIn,buffer.Bytes())')
edit(p,'func (w *GoPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {','func (w *GoPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {\n\tfor _,b:=range buffers {mqtrace.Mark(mqtrace.TunWriteIn,b.Bytes())}')
p=D/'sing-tun/udp_nat.go';imp(p)
edit(p,'func (c *UDPNatConn) enqueue(buffer *buf.Buffer, destination M.Socksaddr) {','func (c *UDPNatConn) enqueue(buffer *buf.Buffer, destination M.Socksaddr) {\n\tmqtrace.Mark(mqtrace.NatIn,buffer.Bytes())')
edit(p,'c.queue = append(c.queue, packet)\n\tc.queuedBytes += cost','c.queue = append(c.queue, packet)\n\tmqtrace.Mark(mqtrace.NatQueued,packet.buffer.Bytes())\n\tc.queuedBytes += cost')
edit(p,'c.service.queuedBytes.Add(-int64(cost))\n\treturn packet, true','c.service.queuedBytes.Add(-int64(cost))\n\tmqtrace.Mark(mqtrace.NatOut,packet.buffer.Bytes())\n\treturn packet, true')
edit(p,'err = c.writer.WritePacket(buffer, destination)','mqtrace.Mark(mqtrace.NatReturn,buffer.Bytes())\n\terr = c.writer.WritePacket(buffer, destination)')
edit(p,'err = w.writer.WritePacketBatch(buffers, destinations)','for _,b:=range buffers {mqtrace.Mark(mqtrace.NatReturn,b.Bytes())}\n\terr = w.writer.WritePacketBatch(buffers, destinations)')
# sing-box packet-copy data plane: successful source read and destination write.
# Retain IDs only (never dereference buffer after transferring ownership).
p=D/'sing/common/bufio/copy_direct.go';imp(p)
edit(p,'dataLen := buffer.Len()\n\t\terr = destinationConn.WritePacket(buffer, destination)','dataLen := buffer.Len()\n\t\tid:=mqtrace.ID(buffer.Bytes());mqtrace.MarkID(mqtrace.CopyRead,id)\n\t\terr = destinationConn.WritePacket(buffer, destination)\n\t\tif err==nil {mqtrace.MarkID(mqtrace.CopyWrite,id)}')
for call in ['destinationConn.WritePacketBatch(buffers, destinations)','destinationConn.WriteConnectedPacketBatch(buffers)']:
    edit(p,'err = '+call,'var ids [256]uint32\n\t\tif len(buffers)>len(ids){panic("trace batch capacity")}\n\t\tfor i,b:=range buffers {ids[i]=mqtrace.ID(b.Bytes());mqtrace.MarkID(mqtrace.CopyRead,ids[i])}\n\t\terr = '+call+'\n\t\tif err==nil {for _,id:=range ids[:len(buffers)]{mqtrace.MarkID(mqtrace.CopyWrite,id)}}',2)
p=D/'sing/common/bufio/copy.go';imp(p)
edit(p,'options.PostReturn(buffer)\n\t\terr = destination.WritePacket(buffer, destinationAddress)','options.PostReturn(buffer)\n\t\tid:=mqtrace.ID(buffer.Bytes());mqtrace.MarkID(mqtrace.CopyRead,id)\n\t\terr = destination.WritePacket(buffer, destinationAddress)\n\t\tif err==nil {mqtrace.MarkID(mqtrace.CopyWrite,id)}')
# Original sing-quic on the server.
p=D/'sing-quic/tuic/packet.go';imp(p)
edit(p,'func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {','func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {\n\tmqtrace.Mark(mqtrace.TuicIn,buffer.Bytes())')
edit(p,'func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {','func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {\n\tmqtrace.Mark(mqtrace.TuicIn,p)')
edit(p,'buffer := message.pack()\n\t\terr := c.quicConn.SendDatagram(buffer.Bytes())','buffer := message.pack()\n\t\tmqtrace.Tuic(mqtrace.TuicEncoded,buffer.Bytes())\n\t\terr := c.quicConn.SendDatagram(buffer.Bytes())')
edit(p,'func (c *udpPacketConn) inputPacket(message *udpMessage) {','func (c *udpPacketConn) inputPacket(message *udpMessage) {\n\tid:=mqtrace.ID(message.data.Bytes());mqtrace.MarkID(mqtrace.TuicDecoded,id)')
edit(p,'case c.data <- message:\n\t\tdefault:','case c.data <- message:\n\t\t\tmqtrace.MarkID(mqtrace.TuicQueued,id)\n\t\tdefault:')
edit(p,'case p := <-c.data:\n\t\t_, err = buffer.ReadOnceFrom(p.data)','case p := <-c.data:\n\t\tmqtrace.Mark(mqtrace.TuicOut,p.data.Bytes())\n\t\t_, err = buffer.ReadOnceFrom(p.data)')
edit(p,'case pkt := <-c.data:\n\t\tn = copy(p, pkt.data.Bytes())','case pkt := <-c.data:\n\t\tmqtrace.Mark(mqtrace.TuicOut,pkt.data.Bytes())\n\t\tn = copy(p, pkt.data.Bytes())')
p=D/'sing-quic/tuic/packet_wait.go';imp(p)
edit(p,'case p := <-c.data:\n\t\tdestination = p.destination','case p := <-c.data:\n\t\tmqtrace.Mark(mqtrace.TuicOut,p.data.Bytes())\n\t\tdestination = p.destination')
# quic-go DATAGRAM queue and actual send. IDs travel in existing encrypted
# packet-buffer metadata; no new payload copies, queue, or map lookup.
p=D/'quic-go/datagram_queue.go';imp(p)
edit(p,'func (h *datagramQueue) Add(f *wire.DatagramFrame) error {','func (h *datagramQueue) Add(f *wire.DatagramFrame) error {\n\tmqtrace.Tuic(mqtrace.QuicIn,f.Data)')
edit(p,'h.sendQueue.PushBack(f)\n\t\t\th.sendMx.Unlock()','h.sendQueue.PushBack(f)\n\t\t\tmqtrace.Tuic(mqtrace.QuicQueued,f.Data)\n\t\t\th.sendMx.Unlock()')
edit(p,'func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {','func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {\n\tmqtrace.Tuic(mqtrace.QuicDecoded,f.Data)')
edit(p,'h.rcvQueue = append(h.rcvQueue, data)\n\t\tqueued = true','h.rcvQueue = append(h.rcvQueue, data)\n\t\tmqtrace.Tuic(mqtrace.QuicRxQueued,data)\n\t\tqueued = true')
edit(p,'h.rcvQueue = h.rcvQueue[1:]\n\t\t\th.rcvMx.Unlock()','h.rcvQueue = h.rcvQueue[1:]\n\t\t\tmqtrace.Tuic(mqtrace.QuicRxOut,data)\n\t\t\th.rcvMx.Unlock()')
p=D/'quic-go/internal/udp/buffer_pool.go'
edit(p,'buf.Data = buf.Data[:0]','buf.Data = buf.Data[:0]\n\tbuf.MQTraceN=0')
edit(p,'type PacketBuffer struct {\n\tData []byte','type PacketBuffer struct {\n\tData []byte\n\tMQTraceIDs [64]uint32\n\tMQTraceN int')
p=D/'quic-go/connection.go';imp(p)
edit(p,'size := buf.Len() - startLen\n\tc.logShortHeaderPacket(p, ecn, size)','size := buf.Len() - startLen\n\tfor _,f:=range p.Frames {if d,ok:=f.Frame.(*wire.DatagramFrame);ok {id:=mqtrace.TuicID(d.Data);if id!=0 {if buf.MQTraceN>=len(buf.MQTraceIDs){panic("trace GSO capacity")};buf.MQTraceIDs[buf.MQTraceN]=id;buf.MQTraceN++;mqtrace.MarkID(mqtrace.QuicPacked,id)}}}\n\tc.logShortHeaderPacket(p, ecn, size)')
p=D/'quic-go/send_queue.go';imp(p)
edit(p,'if err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn); err != nil {','sendErr := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)\n\t\t\tif sendErr==nil {for _,id:=range e.buf.MQTraceIDs[:e.buf.MQTraceN] {mqtrace.MarkID(mqtrace.QuicSent,id)}}\n\t\t\tif err:=sendErr; err != nil {')
# MirzaQUIC client overlay. Compile-time patch only in CI.
p=SB/'protocol/tuic/mirza_packet.go';imp(p)
edit(p,'func (p *mirzaPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {','func (p *mirzaPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {\n\tmqtrace.Mark(mqtrace.TuicIn,data)')
edit(p,'func (p *mirzaPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {','func (p *mirzaPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {\n\tfor _,b:=range buffers {if b!=nil {mqtrace.Mark(mqtrace.TuicIn,b.Bytes())}}')
edit(p,'_, seq, total, index, encoded, data, e := tuicwire.Parse(b)\n\tif e != nil {\n\t\treturn\n\t}', '_, seq, total, index, encoded, data, e := tuicwire.Parse(b)\n\tif e != nil {\n\t\treturn\n\t}\n\tmqtrace.Mark(mqtrace.TuicDecoded,data)')
edit(p,'func (p *mirzaPacketConn) enqueue(m *mirzaPacket) {','func (p *mirzaPacketConn) enqueue(m *mirzaPacket) {\n\tif len(m.parts)==1 {mqtrace.Mark(mqtrace.TuicQueued,m.parts[0])}')
edit(p,'if m != nil {\n\t\t\treturn m, nil\n\t\t}', 'if m != nil {\n\t\t\tif len(m.parts)==1 {mqtrace.Mark(mqtrace.TuicOut,m.parts[0])}\n\t\t\treturn m, nil\n\t\t}')
p=ROOT/'modules/mirzaquic-purego/transport/send_linux.go';imp(p)
edit(p,'if parts != nil {\n\t\t\tprefix, b = parts[i].Header, parts[i].Payload\n\t\t} else {\n\t\t\tb = data[i]\n\t\t}', 'if parts != nil {\n\t\t\tprefix, b = parts[i].Header, parts[i].Payload\n\t\t\tmqtrace.Mark(mqtrace.TuicEncoded,b);mqtrace.Mark(mqtrace.QuicIn,b)\n\t\t} else {\n\t\t\tb = data[i]\n\t\t\tmqtrace.Tuic(mqtrace.QuicIn,b)\n\t\t}')
# An accepted prefix is the exact prefix successfully submitted to native I/O.
edit(p,'s.batch[i] = d\n\t}\n\tif n == 0 {\n\t\treturn SendResult{Blocked: blocked}, nil\n\t}\n\tout, err := s.e.Send(now, s.batch[:n])\n\tif out.Accepted == n && n < count', 's.batch[i] = d\n\t\tif parts!=nil {mqtrace.Mark(mqtrace.QuicPacked,parts[i].Payload)} else {mqtrace.Tuic(mqtrace.QuicPacked,data[i])}\n\t}\n\tif n == 0 {\n\t\treturn SendResult{Blocked: blocked}, nil\n\t}\n\tout, err := s.e.Send(now, s.batch[:n])\n\tfor i:=0;i<out.Accepted;i++ {if parts!=nil {mqtrace.Mark(mqtrace.QuicSent,parts[i].Payload)} else {mqtrace.Tuic(mqtrace.QuicSent,data[i])}}\n\tif out.Accepted == n && n < count')
p=ROOT/'modules/mirzaquic-purego/transport/session_linux.go';imp(p)
edit(p,'if q.cb.Datagram != nil {\n\t\t\tq.cb.Datagram(f.Data)','if q.cb.Datagram != nil {\n\t\t\tmqtrace.Tuic(mqtrace.QuicDecoded,f.Data)\n\t\t\tq.cb.Datagram(f.Data)')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',str(H/'trace.go'),*map(str,files)])
print('TRACE_PATCH_FILES='+str(len(files)),flush=True)
