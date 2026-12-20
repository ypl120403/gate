"""Scoped Pages live telemetry adapter, with no production writes.

Cloudflare Pages live tail can lose records. Matching all controlled samples
is positive evidence about those observed invocations, not an account billing
audit or proof that the stream never dropped unrelated invocations.
"""
from __future__ import annotations
import hashlib
import json
import re
import threading
import time
from urllib.parse import urlsplit, unquote
import requests

API='https://api.cloudflare.com/client/v4'
HEADER='x-gate-run'
SAMPLE_HEADER='x-gate-sample'
CAP=128

class TailError(RuntimeError):
    pass

class ScopedEvents:
    def __init__(self,host,path,nonce,*,native_control=False):
        if not re.fullmatch('[0-9a-f]{32}',nonce) or not (path=='/' if native_control else path.startswith('/video/')):
            raise ValueError('invalid controlled scope')
        self.host,self.path,self.nonce=host,path,nonce
        self.rows=[]
        self.unsafe=False

    def ingest(self,frame):
        # Store only sanitized, matched records, not headers, URLs or raw logs.
        if not isinstance(frame,dict):
            self.unsafe=True;return
        e=frame.get('event')
        if not isinstance(e,dict) or not isinstance(e.get('request'),dict):
            self.unsafe=True;return
        request=e['request']
        headers=request.get('headers')
        if not isinstance(headers,dict):
            self.unsafe=True;return
        headers={str(k).lower():v for k,v in headers.items()}
        if headers.get(HEADER)!=self.nonce:
            return
        try:
            u=urlsplit(request['url'])
            stamp=frame['eventTimestamp']/1000
            marker=headers[SAMPLE_HEADER]
            if (u.scheme!='https' or u.hostname!=self.host or unquote(u.path)!=unquote(self.path)
                or u.query or u.fragment or request.get('method')!='GET'
                or marker not in ('1','2','3') or type(frame['eventTimestamp']) not in (int,float)
                or not isinstance(frame.get('exceptions'),list) or len(self.rows)>=CAP):
                raise ValueError('unexpected controlled event')
            outcome=frame.get('outcome')
            response=e.get('response')
            status=response.get('status') if isinstance(response,dict) else None
            # Do not assert 101 if the provider omitted the response status.
            upgraded=type(status) is int and status == 101
            success=outcome=='ok' and not frame['exceptions'] and upgraded
            self.rows.append({'sample':marker,'at':stamp,'outcome':outcome,'success':success,'upgraded':upgraded,'missing_status':status is None})
        except (KeyError,TypeError,ValueError,OverflowError):
            self.unsafe=True

    def assess(self,report,*,start,end,healthy):
        rows=list(self.rows)
        samples=report.get('samples',[])
        covered=(healthy is True and not self.unsafe and len(samples)==3 and len(rows)==3
            and all(sum(r['sample']==str(i+1) and r['success']
                   and s['at']-5<=r['at']<=s['at']+20 for r in rows)==1
                for i,s in enumerate(samples))
            and start<=report['started_at']<=report['finished_at']<=end)
        phases=[]
        for i,sample in enumerate(samples[:3], 1):
            hits=[r for r in rows if r['sample']==str(i)]
            if not hits:
                phase='no_scoped_event'
            elif len(hits)>1:
                phase='multiple_invocations'
            elif not (healthy is True and not self.unsafe and sample['at']-5<=hits[0]['at']<=sample['at']+20):
                phase='uncertain_scope'
            elif hits[0]['missing_status']:
                phase='unknown_upgrade'
            elif not hits[0]['upgraded']:
                phase='no_upgrade'
            elif not hits[0]['success']:
                phase='upgrade_with_runtime_error'
            elif sample.get('tls_verified') is not True:
                phase='upgrade_without_verified_https'
            elif sample.get('ok') is not True:
                phase='https_validation_failed'
            else:
                phase='verified_https'
            phases.append(phase)
        t={'start':start,'end':end,'complete':False,'requests':len(rows),
           'cpu_errors':sum(r['outcome']=='exceededCpu' for r in rows),
           'disconnect_errors':sum(r['outcome'] in ('canceled','clientDisconnected','streamDisconnected','responseStreamDisconnected') for r in rows)}
        # No automatic elevation of a live-tail stream to an exhaustive log
        # attestation. A separate completeness source is required for strict release.
        return {'scope':{'profile':report['profile'],'route':report['route'],
                 'report_sha256':hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()},
                'telemetry':t,'all_planned_samples_observed':covered,
                'sample_phases':phases,
                'observed_upgrades':sum(r['upgraded'] for r in rows),
                'resource_exceeded':sum(r['outcome']=='exceededResources' for r in rows),
                'internal_errors':sum(r['outcome']=='internalError' for r in rows),
                'sample_counts':[sum(r['sample']==str(i) for r in rows) for i in range(1,4)],
                'exhaustive_invocation_count_verified':False,'strict_release_authorized':False}

class PagesTail:
    """Create/delete a filtered ephemeral tail via the documented Pages API.
    Credentials and raw frames are never written to an artifact.
    """
    def __init__(self,token,account,project,deployment,scope):
        if (not token or not re.fullmatch('[0-9a-f]{32}',account)
                or not re.fullmatch('[a-z0-9-]{1,100}',project)
                or not re.fullmatch('[0-9a-f-]{36}',deployment)):
            raise ValueError('missing scoped Pages authorization or identity')
        self.base='/accounts/'+account+'/pages/projects/'+project+'/deployments/'+deployment+'/tails'
        self.session=requests.Session()
        self.session.trust_env=False
        self.session.headers.update({'Authorization':'Bearer '+token,'Accept':'application/json'})
        self.scope=scope
        self.tail_id=None;self.ws=None;self.thread=None
        self.stop=threading.Event()
        self.healthy=False
        self.started_at=None;self.ended_at=None

    def api(self,method,path,body=None):
        with self.session.request(method,API+path,json=body,allow_redirects=False,timeout=(5,10),stream=True) as r:
            if not 200<=r.status_code<300: raise TailError('Pages tail API refused')
            raw=bytearray()
            for chunk in r.iter_content(8192):
                raw.extend(chunk)
                if len(raw)>1024*1024: raise TailError('oversized Pages tail API response')
            if not raw and method=='DELETE':return {}
            d=json.loads(raw)
            if d.get('success') is not True: raise TailError('Pages tail API failure')
            return d.get('result') or {}

    def __enter__(self):
        import websocket
        try:
            d=self.api('POST',self.base,{'filters':[{'header':{'key':HEADER,'query':self.scope.nonce}}]})
            self.tail_id=d.get('id')
            u=urlsplit(d.get('url',''))
            if (not isinstance(self.tail_id,str) or not re.fullmatch('[0-9a-f-]{16,64}',self.tail_id)
                    or u.scheme!='wss' or u.hostname!='tail.developers.workers.dev'
                    or u.username or u.password):
                raise TailError('unexpected tail endpoint')
            self.ws=websocket.create_connection(d['url'],subprotocols=['trace-v1'],timeout=5,
                  http_no_proxy=['tail.developers.workers.dev'],redirect_limit=0)
            if self.ws.getsubprotocol()!='trace-v1':
                raise TailError('tail subprotocol mismatch')
            self.ws.send(json.dumps({'debug':False}))
            self.ws.settimeout(1)
            self.started_at=time.time()
            self.healthy=True
            self.thread=threading.Thread(target=self._read,daemon=True)
            self.thread.start()
            return self
        except Exception:
            self.healthy=False
            self.__exit__(None,None,None)
            raise TailError('could not establish controlled Pages tail') from None

    def _read(self):
        import websocket
        while not self.stop.is_set():
            try:
                raw=self.ws.recv()
                if not raw or len(raw)>1024*1024:
                    raise TailError('missing or oversized tail event')
                self.scope.ingest(json.loads(raw))
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                if not self.stop.is_set():self.healthy=False
                break

    def __exit__(self,*exc):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=3)
            if self.thread.is_alive(): self.healthy=False
        if self.ws:
            try:self.ws.close(timeout=1)
            except Exception:self.healthy=False
        if isinstance(self.tail_id,str) and re.fullmatch('[0-9a-f-]{16,64}',self.tail_id):
            try:self.api('DELETE',self.base+'/'+self.tail_id)
            except Exception:self.healthy=False
        self.ended_at=time.time()
        self.session.close()
        return False
