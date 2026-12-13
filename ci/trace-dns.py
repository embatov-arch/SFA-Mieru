#!/usr/bin/env python3
import json,socket,struct,sys,time
TARGET='198.19.11.2';NAME=b'\x07mqtrace\x04test\x00'
V4=socket.inet_pton(socket.AF_INET,'192.0.2.42');V6=socket.inet_pton(socket.AF_INET6,'2001:db8::42')
def emit(**kwargs):print('MQDNS_WIRE '+json.dumps(kwargs),flush=True)
if sys.argv[1]=='server':
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((TARGET,5353));s.settimeout(8);print('READY_DNS',flush=True)
 while True:
  try:b,peer=s.recvfrom(4096)
  except socket.timeout:break
  if len(b)<12+len(NAME)+4 or b[12:12+len(NAME)].lower()!=NAME:continue
  qend=12+len(NAME)+4;ident=struct.unpack_from('!H',b)[0];qtype,klass=struct.unpack_from('!HH',b,12+len(NAME))
  if klass!=1 or qtype not in (1,28):continue
  emit(stage='upstream-recv',id=ident,qtype=qtype,time_ns=time.time_ns())
  addr=V4 if qtype==1 else V6
  response=struct.pack('!HHHHHH',ident,0x8180,1,1,0,0)+b[12:qend]+b'\xc0\x0c'+struct.pack('!HHIH',qtype,1,60,len(addr))+addr
  s.sendto(response,peer);emit(stage='upstream-send',id=ident,qtype=qtype,time_ns=time.time_ns())
else:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4);s.connect((TARGET,53))
 for i,qtype in enumerate((1,1,28,28)):
  ident=0x1101+i;b=struct.pack('!HHHHHH',ident,0x0100,1,0,0,0)+NAME+struct.pack('!HH',qtype,1)
  start=time.time_ns();emit(stage='app-send',id=ident,qtype=qtype,time_ns=start,phase='cold' if i%2==0 else 'repeat')
  s.send(b);data=s.recv(4096);end=time.time_ns();h=struct.unpack_from('!HHHHHH',data)
  expected=V4 if qtype==1 else V6
  def skip_name(pos):
   while True:
    n=data[pos];pos+=1
    if n==0:return pos
    if n&0xc0==0xc0:return pos+1
    if n&0xc0:raise ValueError('bad DNS name')
    pos+=n
  pos=12
  for _ in range(h[2]):pos=skip_name(pos)+4
  answers=[]
  for _ in range(h[3]):
   pos=skip_name(pos);typ,klass,ttl,size=struct.unpack_from('!HHIH',data,pos);pos+=10
   answers.append((typ,klass,data[pos:pos+size]));pos+=size
  if h[0]!=ident or h[1]&0x800f!=0x8000 or (qtype,1,expected) not in answers:raise RuntimeError('invalid DNS answer: '+data.hex())
  emit(stage='app-recv',id=ident,qtype=qtype,time_ns=end,rtt_us=(end-start)//1000,phase='cold' if i%2==0 else 'repeat')
 print('MQDNS_COMPLETE=1',flush=True)
