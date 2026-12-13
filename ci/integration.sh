#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/ci-results"
LAST="$OUT"
export MQ_MEMORY_BUDGET_MIB=384 MQ_IO=batch MQ_IO_REPORT=1
mkdir -p "$OUT"
umask 077
cat > "$OUT/server.json" <<'JSON'
{"log":{"level":"warn"},"inbounds":[{"type":"tuic","tag":"tuic-test","listen":"127.0.0.1","listen_port":5443,"users":[{"name":"mirza-test","uuid":"11223344-5566-4788-99aa-bbccddeeff01","password":"mirza-local-test-only"}],"congestion_control":"bbr","auth_timeout":"10s","zero_rtt_handshake":false,"tls":{"enabled":true,"alpn":["h3"]}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
JSON
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -nodes -days 7 -subj /CN=mirzaquic-test -addext subjectAltName=DNS:mirzaquic-test -keyout "$OUT/key.pem" -out "$OUT/cert.pem" 2>/dev/null
python3 - "$LAST/server.json" "$OUT" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[2]);cfg=json.load(open(sys.argv[1]));i=cfg['inbounds'][0];i['listen']='198.18.11.2';i['auth_timeout']='10s';i['tls']['certificate_path']=str(p/'cert.pem');i['tls']['key_path']=str(p/'key.pem');cfg['log']['level']='warn';(p/'server.json').write_text(json.dumps(cfg))
client={'log':{'level':'info'},'inbounds':[{'type':'mixed','tag':'local-socks','listen':'127.0.0.1','listen_port':1080},{'type':'tun','tag':'local-tun','interface_name':'mqa0','address':['172.30.0.1/30'],'mtu':1500,'auto_route':False,'auto_redirect':False,'dns_mode':'disabled'}], 'outbounds':[{'type':'tuic','tag':'native-tuic','server':'198.18.11.2','server_port':5443,'uuid':'11223344-5566-4788-99aa-bbccddeeff01','password':'mirza-local-test-only','congestion_control':'bbr','udp_relay_mode':'native','tls':{'enabled':True,'server_name':'mirzaquic-test','alpn':['h3'],'certificate_path':str(p/'cert.pem')}}],'route':{'final':'native-tuic'}}
(p/'client.json').write_text(json.dumps(client,indent=2))
PY
"$ROOT/dist/sing-box-baseline" check -c "$OUT/server.json"
"$ROOT/dist/sing-box-mirza" check -c "$OUT/client.json"
cat > "$OUT/echo.py" <<'PY'
import asyncio
class UDP(asyncio.DatagramProtocol):
 def connection_made(self,t): self.t=t
 def datagram_received(self,b,a): self.t.sendto(b,a)
async def echo(r,w):
 try:
  while True:
   data=await r.read(65536)
   if not data:break
   w.write(data);await w.drain()
  if w.can_write_eof():w.write_eof();await w.drain()
 finally:w.close();await w.wait_closed()
async def main():
 s=await asyncio.start_server(echo,'198.19.11.2',15555)
 t,_=await asyncio.get_running_loop().create_datagram_endpoint(UDP,local_addr=('198.19.11.2',15555))
 print('ECHO_READY',flush=True)
 async with s:await s.serve_forever()
asyncio.run(main())
PY
cat > "$OUT/test.py" <<'PY'
import asyncio, socket, struct, time, sys
TARGET='198.19.11.2';PORT=15555;PROXY=('127.0.0.1',1080)
ADDR=b'\x01'+socket.inet_aton(TARGET)+struct.pack('!H',PORT)
async def socks(cmd):
 r,w=await asyncio.open_connection(*PROXY);w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00'
 w.write(bytes([5,cmd,0])+ (ADDR if cmd==1 else b'\x01\x00\x00\x00\x00\x00\x00'));await w.drain()
 a=await r.readexactly(4);assert a[:3]==b'\x05\x00\x00',a
 if a[3]==1:host=socket.inet_ntoa(await r.readexactly(4))
 elif a[3]==4:host=socket.inet_ntop(socket.AF_INET6,await r.readexactly(16))
 elif a[3]==3:host=(await r.readexactly((await r.readexactly(1))[0])).decode()
 else:raise ValueError(a)
 port=struct.unpack('!H',await r.readexactly(2))[0];return r,w,host,port
async def tcp(i,mode):
 if mode=='SOCKS':r,w,_,_=await socks(1)
 else:r,w=await asyncio.open_connection(TARGET,PORT)
 data=bytes([i,255-i])*(1024*1024//2)
 async def send():w.write(data);await w.drain();w.write_eof()
 task=asyncio.create_task(send())
 try:
  got=await r.readexactly(len(data));assert got==data,(mode,i,'data corruption');assert await r.read(1)==b'',(mode,i,'missing FIN');await task
 finally:w.close();await w.wait_closed()
async def udp(i,mode):
 r=w=None
 if mode=='SOCKS':
  r,w,host,port=await socks(3);host=PROXY[0] if host in ('0.0.0.0','::') else host;endpoint=(host,port);header=b'\x00\x00\x00'+ADDR
 else:endpoint=(TARGET,PORT);header=b''
 loop=asyncio.get_running_loop();s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setblocking(False)
 try:
  for n in ((1000,4096,8192) if mode=='SOCKS' else (1000,1300,1400)):
   payload=bytes((j+i)%256 for j in range(n));await loop.sock_sendto(s,header+payload,endpoint)
   result,_=await asyncio.wait_for(loop.sock_recvfrom(s,65535),8)
   assert result==header+payload,(mode,i,n,len(result),'UDP data mismatch')
 finally:
  s.close()
  if w:w.close();await w.wait_closed()
async def main():
 for mode in ('SOCKS','TUN'):
  start=time.monotonic();await asyncio.wait_for(asyncio.gather(*(tcp(i,mode) for i in range(8)),*(udp(i,mode) for i in range(4))),45)
  elapsed=time.monotonic()-start
  print(f'{mode}_TCP_STREAMS=8\n{mode}_TCP_BYTES=8388608\n{mode}_UDP_SESSIONS=4\n{mode}_UDP_PACKETS=12\n{mode}_UDP_FRAGMENTATION=PASS\n{mode}_HALF_CLOSE=PASS\n{mode}_GOODPUT_MBPS={8*8388608/elapsed/1e6:.3f}\n{mode}_PASS=1',flush=True)
 print('SINGBOX_NATIVE_INTEGRATION=PASS',flush=True)
asyncio.run(main())
PY
A="mqsb-a-$$";B="mqsb-b-$$";AP=0;BP=0;CP='';SP='';EP=''
stop_pid(){ if [ -n "$1" ];then kill "$1" 2>/dev/null||true;wait "$1" 2>/dev/null||true;fi; }
cleanup(){ stop_pid "$CP";stop_pid "$SP";stop_pid "$EP";if [ "$AP" = 1 ];then ip netns del "$A" 2>/dev/null||true;fi;if [ "$BP" = 1 ];then ip netns del "$B" 2>/dev/null||true;fi; }
trap cleanup EXIT;trap 'exit 130' INT;trap 'exit 143' TERM
ip netns add "$A";AP=1;ip netns add "$B";BP=1
ip -n "$A" link set lo up;ip -n "$B" link set lo up
ip -n "$A" link add veth0 type veth peer name veth1 netns "$B"
ip -n "$A" addr add 198.18.11.1/30 dev veth0;ip -n "$B" addr add 198.18.11.2/30 dev veth1
ip -n "$A" link set veth0 up;ip -n "$B" link set veth1 up
ip -n "$B" addr add 198.19.11.2/32 dev lo
ip netns exec "$B" nice -n 19 python3 -u "$OUT/echo.py" > "$OUT/echo.log" 2>&1 & EP=$!
for i in $(seq 1 50);do grep -q '^ECHO_READY$' "$OUT/echo.log"&&break;sleep .1;done
grep -q '^ECHO_READY$' "$OUT/echo.log"
ip netns exec "$B" nice -n 19 "$ROOT/dist/sing-box-baseline" run -c "$OUT/server.json" > "$OUT/server.log" 2>&1 & SP=$!
for i in $(seq 1 50);do if ip netns exec "$B" ss -H -lun |grep -q '198.18.11.2:5443';then break;fi;if ! kill -0 "$SP" 2>/dev/null;then cat "$OUT/server.log";exit 1;fi;sleep .1;done
ip netns exec "$B" ss -H -lun|grep '198.18.11.2:5443'
ip netns exec "$A" nice -n 19 "$ROOT/dist/sing-box-mirza" run -c "$OUT/client.json" > "$OUT/client.log" 2>&1 & CP=$!
for i in $(seq 1 100);do if ip -n "$A" link show mqa0 >/dev/null 2>&1 && ip netns exec "$A" ss -H -ltn |grep -q '127.0.0.1:1080';then break;fi;if ! kill -0 "$CP" 2>/dev/null;then cat "$OUT/client.log";exit 1;fi;sleep .1;done
ip -n "$A" link show mqa0
ip netns exec "$A" ss -H -ltn|grep '127.0.0.1:1080'
ip -n "$A" route replace 198.19.11.2/32 dev mqa0
ip -n "$A" route get 198.19.11.2
echo '=== RUN ORIGINAL SING-BOX SERVER + NEW CLIENT (SOCKS AND TUN) ==='
STATUS=0
ip netns exec "$A" nice -n 19 timeout 100s python3 -u "$OUT/test.py" > "$OUT/test.log" 2>&1 || STATUS=$?
cat "$OUT/test.log"
stop_pid "$CP";CP='';stop_pid "$SP";SP=''
echo '=== NATIVE TRANSPORT REPORT ==='
grep -E 'MIRZAQUIC_|^IO_|^TX_|^RX_|^GSO_|^GRO_|^PEAK_|^POLL_|^ENGINE_' "$OUT/client.log"||true
if [ "$STATUS" = 0 ] && grep -q '^SINGBOX_NATIVE_INTEGRATION=PASS$' "$OUT/test.log" && grep -q "^${MQ_EXPECT_SESSION:-MIRZAQUIC_NATIVE_SESSION=OK}$" "$OUT/client.log";then
 echo '=== MIRZAQUIC SING-BOX INTEGRATION PASS ==='
else
 tail -n 60 "$OUT/client.log";tail -n 40 "$OUT/server.log";exit 1
fi
