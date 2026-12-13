#!/usr/bin/env python3
import json,pathlib
root=pathlib.Path('trace-results')
def rows(log,marker):
 return [dict(x.split('=',1) for x in l.split()[1:] if '=' in x) for l in log.splitlines() if l.startswith(marker+' ')]
def load(rate,mode,direction):
 p=root/(f'controlled-{rate}-{0 if mode=="baseline" else 1}'+('-tun' if mode=='tun' else ''))
 a=json.loads((p/f'{direction}-summary.json').read_text());m=json.loads((p/f'{direction}-tun-metrics.json').read_text())
 role='client' if direction=='up' else 'server'
 r=max(rows((p/f'{direction}-{role}.log').read_text(),'MQTXRING'),key=lambda x:int(x['admitted']))
 t=rows((p/f'{direction}-client.log').read_text(),'MQTUN_STATS')
 if not t:raise RuntimeError('missing TUN engine counters '+str(p))
 keys=set(t[0]);tun={k:(max if 'max' in k else sum)(int(x[k]) for x in t) for k in keys}
 n=a[0]['unique_packets'];accepted=a[1]['unique_packets'];ingress=a[2]['unique_packets'];received=a[-1]['unique_packets']
 return dict(offered_mbps=a[0]['rate_mbps_window'],received_mbps=a[-1]['rate_mbps_window'],offered=n,accepted=accepted,ingress=ingress,received=received,loss_pct=round(100*(n-received)/max(n,1),4),pre_ingress_missing=accepted-ingress,post_ingress_missing=ingress-received,read_grants=int(r['read_grants']),tx_calls=int(r['send_calls']),ring_waits=int(r['full_waits']),ring_wait_ms=round(int(r['full_wait_ns'])/1e6,3),max_group=int(r['max_logical_group']),cpu=m['cpu'],tun_linux=m['link'],tun_engine=tun)
for rate in (1000,3000):
 for direction in ('up','down'):
  print('MQTUN_ABC '+json.dumps(dict(target_mbps=rate,direction=direction,**{mode:load(rate,mode,direction) for mode in ('baseline','overlap','tun')})),flush=True)
