"""Assemble private canary results and independently collected server telemetry.

This is a local data adapter, not a telemetry collector or attestation service.
Do not set complete=true for sampled/aggregate-only metrics or missing logs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import time

import gate_route_quality as quality


def assemble(report, telemetry, *, now):
    """Require exact profile, route and report hash to prevent accidental mixing."""
    if report.get('version')!=1 or report.get('complete') is not False or report.get('telemetry') is not None:
        raise ValueError('expected incomplete private canary report')
    digest=hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
    if set(telemetry)!={'report_sha256','profile','route','telemetry'} or telemetry['report_sha256']!=digest or telemetry['profile']!=report['profile'] or telemetry['route']!=report['route']:
        raise ValueError('telemetry/report identity mismatch')
    t=telemetry['telemetry']
    if not isinstance(t,dict) or t.get('start',0)>report['started_at'] or t.get('end',0)<report['finished_at']:
        raise ValueError('telemetry does not cover entire canary run')
    row={**report['route'],'target':report['target'],'expected_exit':report['expected_exit'],'samples':report['samples'],'telemetry':t}
    result={'version':1,'profile':report['profile'],'routes':[row]}
    if not quality.eligible_routes(json.dumps(result),result['profile'],[row['entry']],now):
        raise ValueError('route has insufficient or failed evidence')
    return result


def read_private(path, public):
    if path.resolve().is_relative_to(public.resolve()):
        raise ValueError('private files must be outside public directory')
    with path.open('rb') as f:
        data=f.read(quality.MAX_BYTES+1)
    if len(data)>quality.MAX_BYTES:
        raise ValueError('private evidence file too large')
    return json.loads(data,object_pairs_hook=quality.unique)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--report',type=Path,required=True);p.add_argument('--telemetry',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--public-dir',type=Path,default=Path('public'))
    p.add_argument('--trusted-telemetry',action='store_true',required=True)
    a=p.parse_args()
    try:
        if a.output.exists() or a.output.resolve().is_relative_to(a.public_dir.resolve()): raise ValueError('new private output required')
        r=assemble(read_private(a.report,a.public_dir),read_private(a.telemetry,a.public_dir),now=time.time())
        with os.fdopen(os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',encoding='utf8') as f:
            json.dump(r,f,indent=2,allow_nan=False)
        return 0
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        print('Evidence refused: incomplete, unqualified or mismatched controlled measurements.')
        return 2


if __name__=='__main__': raise SystemExit(main())
