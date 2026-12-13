#!/usr/bin/env python3
import csv, json, os, pathlib, signal, statistics, subprocess as sp, time
ROOT=pathlib.Path(__file__).resolve().parent.parent
OUT=ROOT/'bench-results'; OUT.mkdir(exist_ok=True)
RATES=(100,500,1000,1500); SECONDS=10; REPS=2
STOCK='fcb5e9cd7eff1c0db45843c2e446783df2f7683e'
CUSTOM='7debde97902a671dbb39fc64475bfb5bd288d222'
A,B,C=(f'mqb{os.getpid()}{x}' for x in 'abc'); SERVER='198.18.11.2'; TARGET='198.19.11.2'
BINS={'stock':ROOT/'dist/sing-box-stock','mirza':ROOT/'dist/sing-box-trace'}
ENV={k:v for k,v in os.environ.items() if not k.startswith('MQ_') and k!='GOMAXPROCS'}
ENV.update(MQ_DIRECT_PATH='1',MQ_TX_RING='1',MQ_UNIFIED_GRANT='1',MQ_ALL_GRANTS='1',MQ_GRANT_OVERLAP='1',MQ_TUN_QUANTUM='1',MQ_AUDIT='0')
HZ=os.sysconf('SC_CLK_TCK'); children=[]; namespaces=[]
def cmd(*args,ns=None,check=True):
 argv=(['ip','netns','exec',ns] if ns else [])+list(map(str,args))
 result=sp.run(argv,check=False,text=True,stdout=sp.PIPE,stderr=sp.PIPE,env=ENV)
 if check and result.returncode:
  raise RuntimeError(f'command failed ({result.returncode}): {argv!r}; stderr={result.stderr.strip()}; stdout={result.stdout.strip()}')
 return result
def ip(ns,*args,check=True):return cmd('ip','-n',ns,*args,check=check)
def launch(ns,args,path):
 with path.open('w') as f: p=sp.Popen(['ip','netns','exec',ns]+list(map(str,args)),stdout=f,stderr=sp.STDOUT,env=ENV)
 children.append(p);return p
def stop(p):
 if p.poll() is None:
  p.send_signal(signal.SIGTERM)
  try:p.wait(4)
  except sp.TimeoutExpired:p.kill();p.wait()
def wait_for(p,predicate,label):
 for _ in range(100):
  if p.poll() is not None:raise RuntimeError(f'{label} exited {p.returncode}')
  if predicate():return
  time.sleep(.1)
 raise RuntimeError(f'{label} not ready')
def proc(p):
 try:
  stat=pathlib.Path(f'/proc/{p.pid}/stat').read_text().rsplit(')',1)[1].split()
  status=pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines()
  d={x.split(':',1)[0]:x.split(':',1)[1].strip() for x in status if ':' in x}
  return dict(cpu_s=(int(stat[11])+int(stat[12]))/HZ,rss_mib=int(d['VmRSS'].split()[0])/1024,hwm_mib=int(d['VmHWM'].split()[0])/1024,threads=int(d['Threads']),allowed=d['Cpus_allowed_list'])
 except (FileNotFoundError,ProcessLookupError,KeyError):return None
def host():
 return {l.split()[0]:list(map(int,l.split()[1:9])) for l in pathlib.Path('/proc/stat').read_text().splitlines() if l.startswith('cpu')}
def host_delta(a,b):
 out={}
 for k in a.keys()&b.keys():
  d=[y-x for x,y in zip(a[k],b[k])]; total=sum(d)
  if total:out[k]=round(100*(total-d[3]-d[4])/total,3)
 return out
def link():return json.loads(ip(A,'-j','-s','link','show','dev','mqa0').stdout)[0]['stats64']
def metrics(first,last,samples,wall,received_bytes):
 cpu=last['cpu_s']-first['cpu_s']; gbits=received_bytes*8/1e9
 return dict(cpu_seconds=round(cpu,4),cpu_core_pct=round(100*cpu/wall,3),cpu_seconds_per_gbit=round(cpu/gbits,5) if gbits else None,idle_rss_mib=round(first['rss_mib'],3),mean_rss_mib=round(statistics.mean(x['rss_mib'] for x in samples),3),peak_sampled_rss_mib=round(max(x['rss_mib'] for x in samples),3),lifetime_hwm_mib=round(last['hwm_mib'],3),threads_peak=max(x['threads'] for x in samples),allowed_cpus=last['allowed'])
def summary(j,proto):
 if 'error' in j:raise RuntimeError(j['error'])
 end=j['end']; sent=end.get('sum_sent'); received=end.get('sum_received')
 # iperf3 versions that only emit one UDP summary may put the receiver
 # summary in the server JSON; never substitute sender bytes for receiver bytes.
 if not sent or not received:raise RuntimeError(f'iperf3 sender/receiver summaries missing: {list(end)}')
 out=dict(sent_bytes=int(sent['bytes']),received_bytes=int(received['bytes']),sent_mbps=sent['bits_per_second']/1e6,received_mbps=received['bits_per_second']/1e6,sender_seconds=sent['seconds'],receiver_seconds=received['seconds'])
 if proto=='udp':
  rx=received if 'lost_packets' in received else end.get('sum',{})
  if 'lost_packets' not in rx:raise RuntimeError('missing UDP receiver loss counters')
  out.update(lost_packets=int(rx['lost_packets']),packets=int(rx['packets']),loss_pct=float(rx['lost_percent']),jitter_ms=float(rx['jitter_ms']),sent_packets=int(sent.get('packets',out['sent_bytes']//1100)),delivery_byte_shortfall=max(0,out['sent_bytes']-out['received_bytes']),delivery_shortfall_pct=100*max(0,out['sent_bytes']-out['received_bytes'])/max(1,out['sent_bytes']))
 else:out.update(retransmits=int(sent.get('retransmits',0)),loss_pct=None)
 return out
def one(variant,proto,rate,direction,rep,sc,cc):
 folder=OUT/f'{rep}-{proto}-{rate}-{direction}-{variant}';folder.mkdir(exist_ok=False)
 ps=[]; binary=BINS[variant]
 try:
  server=launch(B,[binary,'run','-c',sc],folder/'server.log');ps.append(server)
  wait_for(server,lambda:':5443' in cmd('ss','-H','-lun',ns=B).stdout,'TUIC server')
  client=launch(A,[binary,'run','-c',cc],folder/'client.log');ps.append(client)
  wait_for(client,lambda:ip(A,'link','show','dev','mqa0',check=False).returncode==0,'TUN client')
  ip(A,'route','replace',TARGET+'/32','dev','mqa0')
  endpoint=launch(C,['iperf3','-s','-1','-J','-B',TARGET],folder/'iperf-server.json');ps.append(endpoint)
  wait_for(endpoint,lambda:':5201' in cmd('ss','-H','-ltn',ns=C).stdout,'iperf server')
  time.sleep(.5)
  roles={'client':client,'server':server};first={k:proc(p) for k,p in roles.items()};assert all(first.values()),first
  samples={k:[v] for k,v in first.items()};gen_samples={'sender_client':[], 'endpoint':[]}
  before=link(); h0=host();start=time.monotonic()
  args=['iperf3','-c',TARGET,'-J','-t',str(SECONDS),'-P','1','-b',f'{rate}M','--connect-timeout','5000']
  if proto=='udp':args+=['-u','-l','1100']
  if direction=='down':args+=['-R']
  app=launch(A,args,folder/'iperf-client.json');ps.append(app)
  while app.poll() is None:
   if time.monotonic()-start>SECONDS+20:raise RuntimeError('iperf timeout')
   for k,p in roles.items():
    v=proc(p)
    if v is None:raise RuntimeError(f'{k} disappeared')
    samples[k].append(v)
   for k,p in [('sender_client',app),('endpoint',endpoint)]:
    v=proc(p)
    if v:gen_samples[k].append(v)
   time.sleep(.2)
  wall=time.monotonic()-start;last={k:proc(p) for k,p in roles.items()};assert all(last.values()),last
  h1=host();after=link();assert app.returncode==0,(folder,app.returncode)
  endpoint.wait(timeout=10);assert endpoint.returncode==0,(folder,endpoint.returncode)
  j=json.loads((folder/'iperf-client.json').read_text());m=summary(j,proto)
  # Native confirmation is necessary: never count a silent fallback as our core.
  if variant=='mirza':
   cl=(folder/'client.log').read_text();sl=(folder/'server.log').read_text()
   assert 'MIRZAQUIC_PUREGO_SESSION=OK' in cl,'native client session not confirmed'
   assert 'MIRZAQUIC_NATIVE_AUTH=OK' in sl,'native server auth not confirmed'
  for k,v in last.items():samples[k].append(v)
  out=dict(variant=variant,protocol=proto,target_mbps=rate,direction=direction,repeat=rep,**m,wall_s=round(wall,4),host_busy_pct=host_delta(h0,h1),tun_tx_dropped=after['tx']['dropped']-before['tx']['dropped'],tun_rx_dropped=after['rx']['dropped']-before['rx']['dropped'],**{k:metrics(first[k],last[k],samples[k],wall,m['received_bytes']) for k in roles})
  out['target_reached']=m['sent_mbps']>=rate*.99;out['receiver_target_reached']=m['received_mbps']>=rate*.99
  out['generator_sampled_cpu_s']={k:round(max(x['cpu_s'] for x in a),3) if a else None for k,a in gen_samples.items()}
  (folder/'metrics.json').write_text(json.dumps(out,indent=2)); print('MQBENCH '+json.dumps(out,separators=(',',':')),flush=True);return out
 finally:
  for p in reversed(ps):stop(p)
def main():
 for ns in (A,B,C):cmd('ip','netns','add',ns);namespaces.append(ns);ip(ns,'link','set','lo','up')
 ip(A,'link','add','veth0','type','veth','peer','name','veth1','netns',B);ip(B,'link','add','veth2','type','veth','peer','name','veth3','netns',C)
 for ns,dev,addr in [(A,'veth0','198.18.11.1/30'),(B,'veth1','198.18.11.2/30'),(B,'veth2','198.19.11.1/30'),(C,'veth3','198.19.11.2/30')]:
  ip(ns,'addr','add',addr,'dev',dev)
  ip(ns,'link','set','dev',dev,'mtu','1500','up')
 ip(A,'route','add','default','via',SERVER);ip(C,'route','add','default','via','198.19.11.1')
 cert=OUT/'cert.pem';key=OUT/'key.pem';cmd('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-sha256','-nodes','-days','2','-subj','/CN=mirzaquic-test','-addext','subjectAltName=DNS:mirzaquic-test','-keyout',key,'-out',cert)
 u='11223344-5566-4788-99aa-bbccddeeff01';pw='mirza-local-test-only';tls={'enabled':True,'alpn':['h3'],'certificate_path':str(cert)}
 sc=OUT/'server.json';cc=OUT/'client.json'
 sc.write_text(json.dumps({'log':{'level':'warn'},'inbounds':[{'type':'tuic','tag':'server','listen':SERVER,'listen_port':5443,'users':[{'name':'trace','uuid':u,'password':pw}],'congestion_control':'bbr','auth_timeout':'10s','zero_rtt_handshake':False,'tls':{**tls,'key_path':str(key)}}],'outbounds':[{'type':'direct','tag':'direct'}],'route':{'final':'direct'}}))
 cc.write_text(json.dumps({'log':{'level':'warn'},'inbounds':[{'type':'tun','tag':'tun','interface_name':'mqa0','address':['172.30.0.1/30'],'mtu':1500,'auto_route':False,'auto_redirect':False,'dns_mode':'disabled'}],'outbounds':[{'type':'tuic','tag':'out','server':SERVER,'server_port':5443,'uuid':u,'password':pw,'congestion_control':'bbr','udp_relay_mode':'native','tls':{**tls,'server_name':'mirzaquic-test'}}],'route':{'final':'out'}}))
 for b in BINS.values():
  cmd(b,'check','-c',sc);cmd(b,'check','-c',cc)
  print('MQBENCH_BINARY '+str(b)+' '+cmd(b,'version').stdout,flush=True)
 meta=dict(stock=STOCK,mirza=CUSTOM,rates=RATES,seconds=SECONDS,repeats=REPS,allowed_cpus=sorted(os.sched_getaffinity(0)),iperf_version=cmd('iperf3','--version').stdout,host=cmd('uname','-a').stdout,go=cmd('go','version').stdout,cpu_max=pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip() if pathlib.Path('/sys/fs/cgroup/cpu.max').exists() else None,notes='CPU seconds from proc stat; sampled RSS, not heap or energy; 100% = one core; no affinity or GOMAXPROCS override; one flow at a time; full TUN-TUIC path; no per-packet trace; local isolated link, no WAN impairment; iperf3 requested rate is not guaranteed offered rate')
 (OUT/'metadata.json').write_text(json.dumps(meta,indent=2));print('MQBENCH_META '+json.dumps(meta),flush=True)
 allrows=[];fail=[]
 for rep in range(1,REPS+1):
  for proto in ('tcp','udp'):
   for rate in RATES:
    for direction in ('up','down'):
     for variant in (('stock','mirza') if rep==1 else ('mirza','stock')):
      try:allrows.append(one(variant,proto,rate,direction,rep,sc,cc))
      except Exception as e:
       f=dict(variant=variant,protocol=proto,target_mbps=rate,direction=direction,repeat=rep,error=str(e));fail.append(f);print('MQBENCH_ERROR '+json.dumps(f),flush=True)
      (OUT/'all.json').write_text(json.dumps(allrows,indent=2))
      (OUT/'errors.json').write_text(json.dumps(fail,indent=2))
 flat=[]
 for x in allrows:
  flat.append({**{k:v for k,v in x.items() if not isinstance(v,dict)},**{f'{role}_{k}':v for role in ('client','server') for k,v in x[role].items()}})
 if flat:
  fields=list(dict.fromkeys(k for x in flat for k in x))
  with (OUT/'all.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(flat)
 for proto in ('tcp','udp'):
  for rate in RATES:
   for direction in ('up','down'):
    o={}
    for variant in ('stock','mirza'):
     a=[x for x in allrows if (x['protocol'],x['target_mbps'],x['direction'],x['variant'])==(proto,rate,direction,variant)]
     if len(a)!=REPS:continue
     med=lambda xs:round(statistics.median(xs),4)
     o[variant]=dict(sent_mbps=med([x['sent_mbps'] for x in a]),received_mbps=med([x['received_mbps'] for x in a]),max_loss_pct=max((x['loss_pct'] or 0) for x in a) if proto=='udp' else None,max_delivery_shortfall_pct=max(x['delivery_shortfall_pct'] for x in a) if proto=='udp' else None,all_target_reached=all(x['target_reached'] for x in a),all_receiver_target_reached=all(x['receiver_target_reached'] for x in a),retransmits=sum(x.get('retransmits',0) for x in a) if proto=='tcp' else None,**{role:{k:med([x[role][k] for x in a]) for k in ('cpu_core_pct','cpu_seconds_per_gbit','mean_rss_mib','peak_sampled_rss_mib')} for role in ('client','server')})
    print('MQBENCH_AB '+json.dumps(dict(protocol=proto,target_mbps=rate,direction=direction,**o),separators=(',',':')),flush=True)
 if fail or len(allrows)!=64:raise RuntimeError(f'incomplete matrix: {len(allrows)}/64, failures={len(fail)}')
try:main()
finally:
 for p in reversed(children):stop(p)
 for ns in reversed(namespaces):cmd('ip','netns','del',ns,check=False)
