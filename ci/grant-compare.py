#!/usr/bin/env python3
import json, pathlib
root=pathlib.Path('trace-results')
def load(rate,mode,direction):
 p=root/f'controlled-{rate}-{mode}'
 a=json.loads((p/f'{direction}-summary.json').read_text())
 role='client' if direction=='up' else 'server'
 logs=(p/f'{direction}-{role}.log').read_text().splitlines()
 rings=[dict(x.split('=',1) for x in l.split()[1:] if '=' in x) for l in logs if l.startswith('MQTXRING ')]
 r=max(rings,key=lambda x:int(x['admitted']))
 received=a[-1]['unique_packets'];offered=a[0]['unique_packets'];accepted=a[1]['unique_packets']; ingress=a[2]['unique_packets']
 o=dict(offered_mbps=a[0]['rate_mbps_window'],accepted_mbps=a[1]['rate_mbps_window'],received_mbps=a[-1]['rate_mbps_window'],offered=offered,accepted=accepted,ingress=ingress,received=received,loss_pct=round(100*(offered-received)/max(1,offered),4),pre_ingress_missing=accepted-ingress,post_ingress_missing=ingress-received,read_grants=int(r['read_grants']),tx_calls=int(r['send_calls']),ring_waits=int(r['full_waits']),ring_wait_ms=round(int(r['full_wait_ns'])/1e6,3),max_group=int(r['max_logical_group']),quantum=int(r['max_quantum']))
 rx=[dict(x.split('=',1) for x in l.split()[1:] if '=' in x) for l in logs if l.startswith('MQRX_REUSE ')]
 if rx:
  s=max(rx,key=lambda x:int(x['received']));o.update(rx_syscalls=int(s['syscalls']),rx_descriptors_built=int(s['descriptors_built']),rx_requested=int(s['requested']))
 return o
for rate in (1000,3000):
 for direction in ('up','down'):
  a=load(rate,0,direction);b=load(rate,1,direction)
  print('MQOVERLAP_AB '+json.dumps(dict(target_mbps=rate,direction=direction,baseline=a,overlap=b,delta_pct=round(100*(b['received_mbps']/max(a['received_mbps'],1)-1),3),offered_difference_pct=round(100*(b['offered_mbps']/max(a['offered_mbps'],1)-1),3))),flush=True)
