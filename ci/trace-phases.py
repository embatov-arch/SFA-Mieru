#!/usr/bin/env python3
import pathlib,subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent;SB=ROOT/'sing-box';D=ROOT/'trace-deps'
helper=D/'sing/common/mqtrace/phases.go'
helper.write_text(r'''package mqtrace
import("fmt";"os";"time")
func Phase(label string)func(){
 if os.Getenv("MQ_TRACE_FILE")=="" {return func(){}}
 start:=time.Now();fmt.Fprintf(os.Stderr,"MQPHASE %s begin_ns=%d\n",label,start.UnixNano())
 return func(){fmt.Fprintf(os.Stderr,"MQPHASE %s end_ns=%d duration_us=%d\n",label,time.Now().UnixNano(),time.Since(start).Microseconds())}
}
func DNSPhase(label,name string,id uint16)func(){
 if name!="mqtrace.test." || os.Getenv("MQ_TRACE_FILE")=="" {return func(){}}
 return Phase(fmt.Sprintf("dns.%s.%s.%d",label,name,id))
}
''')
files={}
def edit(p,a,b,n=1):
 s=files[p] if p in files else p.read_text();assert s.count(a)==n,(p,a,s.count(a));files[p]=s.replace(a,b)
def imp(p):edit(p,'import (\n','import (\n\t"github.com/sagernet/sing/common/mqtrace"\n')
p=SB/'route/route.go';imp(p)
a='selectedRule, _, _, packetBuffers, err := r.matchRule(ctx, &metadata, nil, conn)'
edit(p,a,'phaseDone:=mqtrace.Phase("route.packet.match."+metadata.Destination.String())\n\t'+a+'\n\tphaseDone()')
p=SB/'protocol/tuic/mirza_session.go';imp(p)
a='conn, e := mq.DialConnected(ctx, sessionCtx, sock, cfg, c.uuid, c.password)'
edit(p,a,'phaseDone:=mqtrace.Phase("mirza.quic_tls_tuic_auth")\n\t'+a+'\n\tphaseDone()')
# Measure real async DNS lookup path and synchronous fallback, not add DNS to each data packet.
for path,receiver,typ,signature,asyncsig in [
 ('dns/router.go','r *Router','mDNS','func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {','func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {'),
 ('dns/client.go','c *Client','dns','func (c *Client) Exchange(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) (*dns.Msg, error) {','func (c *Client) ExchangeAsync(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool, callback func(response *dns.Msg, err error)) {'),
 ('dns/transport/udp.go','t *UDPTransport','mDNS','func (t *UDPTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','func (t *UDPTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {')]:
 p=SB/path;imp(p);label=receiver.split('*')[1]
 edit(p,signature,signature+f'\n\tif len(message.Question)==1 {{defer mqtrace.DNSPhase("{label}.sync",message.Question[0].Name,message.Id)()}}')
 edit(p,asyncsig,asyncsig+f'\n\tif len(message.Question)==1 {{done:=mqtrace.DNSPhase("{label}.async",message.Question[0].Name,message.Id); original:=callback; callback=func(response *{typ}.Msg,err error){{done();original(response,err)}}}}')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',str(helper),*map(str,files)])
print('DNS_PHASE_HOOKS='+str(len(files)))
