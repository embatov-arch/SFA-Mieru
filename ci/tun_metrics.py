"""Linux snapshots, outside the packet data path. Process CPU is CPU-core %
(100% = one fully occupied core), per-core totals are host-wide, not per-process.
"""
import json, os, pathlib, time

def proc_ticks(p):
 try:
  x=pathlib.Path(f'/proc/{p.pid}/stat').read_text().rsplit(')',1)[1].split()
  return [int(x[11]),int(x[12])]
 except (FileNotFoundError,ProcessLookupError):return None

def host_ticks():
 return {x[0]:list(map(int,x[1:9])) for l in pathlib.Path('/proc/stat').read_text().splitlines() if (x:=l.split()) and x[0].startswith('cpu')}

def softnet():
 return [list(map(lambda x:int(x,16),l.split()[:3])) for l in pathlib.Path('/proc/net/softnet_stat').read_text().splitlines()]

def snap(cmd,ns,processes):
 q=cmd('tc','-s','-j','qdisc','show','dev','mqa0',ns=ns,check=False)
 s=cmd('ip','-j','-s','link','show','dev','mqa0',ns=ns)
 return dict(time_ns=time.monotonic_ns(),process={k:proc_ticks(p) for k,p in processes.items()},host=host_ticks(),softnet=softnet(),tun=json.loads(s.stdout)[0],qdisc=json.loads(q.stdout) if q.returncode==0 else None,qdisc_error=q.stderr if q.returncode else None)

def cpu_delta(a,b):
 dt=(b['time_ns']-a['time_ns'])/1e9;hz=os.sysconf('SC_CLK_TCK')
 proc={k:round(sum(y-x for x,y in zip(v,b['process'][k]))/hz/dt*100,2) for k,v in a['process'].items() if v is not None and b['process'].get(k) is not None}
 core={}
 for k,v in a['host'].items():
  if k not in b['host']:continue
  d=[y-x for x,y in zip(v,b['host'][k])];total=sum(d)
  if total>0:core[k]=round(100*(total-d[3]-d[4])/total,2)
 return dict(wall_s=round(dt,3),process_core_pct=proc,host_busy_pct=core)

def link_delta(a,b):
 x=a['tun']['stats64'];y=b['tun']['stats64']
 out={k:{f:y[k][f]-v for f,v in x[k].items() if f in y[k]} for k in ('rx','tx')}
 out['tx_queue_len']=b['tun'].get('txqlen')
 if a['qdisc'] is not None and b['qdisc'] is not None:
  def total(q,k):return sum(int(x.get(k,0)) for x in q)
  out['qdisc']={k:total(b['qdisc'],k)-total(a['qdisc'],k) for k in ('drops','overlimits','requeues')}
  out['qdisc_kinds']=[x.get('kind') for x in b['qdisc']]
 else:out['qdisc']=None
 out['host_softnet_dropped_delta']=sum(y[1]-x[1] for x,y in zip(a['softnet'],b['softnet']))
 out['host_softnet_time_squeeze_delta']=sum(y[2]-x[2] for x,y in zip(a['softnet'],b['softnet']))
 return out
