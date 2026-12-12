"""Reviewed, bounded public CT-index intake; never connects to catalogue endpoints."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import ssl
import time
from urllib.parse import urlencode
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request
from cryptography import x509
from cryptography.x509.oid import ExtensionOID
from . import attestation as a, autonomous_evidence as ae, campaign, certificate_intelligence as ci, sector_certificates as sc, public_tls_pilot as pilot

ENGINE = 'GLOBAL-CERTIFICATES-1.0'
SOURCE = 'https://crt.sh'
ORDER = ('FINTECH','BANKING','HEALTH','ENERGY','OIL_GAS','TELECOM','GOV','TECH')
MAX_REQUESTS_24H = 100
MIN_INTERVAL = 10
MAX_DOMAINS_RUN = 50
MAX_SEARCH = 2_000_000
MAX_ERROR_BODY = 16384
REVISION = '0.9.10.1'


class SourceHTTPError(OSError):
    def __init__(self, status, ref, body, truncated):
        super().__init__(f'HTTP {status}: revisión de fuente requerida')
        self.status, self.ref, self.body, self.truncated = status, ref, body, truncated


def retain_response(root, raw, cap):
    if not isinstance(raw, bytes) or len(raw)>cap: raise ValueError('Respuesta fuera del límite local')
    digest=a.sha(raw); path=a.private_dir(root/'responses')/digest
    if path.exists():
        if a.private_read(path,cap)!=raw: raise ValueError('Respuesta archivada corrupta')
    else: a.write_atomic(path,raw)
    return digest


def rejection(exc):
    # Parser diagnostics are local; never treat a rejection as absence of certificates.
    return {'error_type':type(exc).__name__, 'reason':str(exc)[:350]}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('Redirección rechazada; revisar fuente')


def fetch(query, limit):
    # Only the fixed HTTPS origin, no credentials, proxy, redirect or fallback.
    url=SOURCE+'/?'+urlencode(query)
    opener=build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    req=Request(url,headers={'User-Agent':'Q-MONITOR-314/0.9.10.1 (research certificate intake)', 'Accept-Encoding':'identity'})
    try:
        with opener.open(req,timeout=20) as response:
            if response.status!=200 or response.geturl()!=url: raise ValueError('Respuesta HTTP fuera de alcance')
            raw=response.read(limit+1)
    except HTTPError as exc:
        with exc:
            try: body=exc.read(MAX_ERROR_BODY+1)
            except (OSError, ValueError): body=b''
        raise SourceHTTPError(exc.code,url,body[:MAX_ERROR_BODY],len(body)>MAX_ERROR_BODY) from exc
    if len(raw)>limit: raise ValueError('Respuesta supera límite local')
    return raw,url


def candidates(raw, host):
    rows=a.parse(raw)
    if not isinstance(rows,list): raise ValueError('Índice CT: formato inválido')
    found={}
    for r in rows:
        if not isinstance(r,dict): raise ValueError('Índice CT: fila inválida')
        names=r.get('name_value')
        if not isinstance(names,str) or host not in {n.strip().lower() for n in names.splitlines()}: continue
        i=r.get('id'); stamp=r.get('not_before')
        if type(i) is not int or not 0<i<10**16 or not isinstance(stamp,str) or len(stamp)>40: continue
        found[i]=max(stamp,found.get(i,''))
    return [i for i,_ in sorted(found.items(),key=lambda kv:(kv[1],kv[0]),reverse=True)][:2]


def validate_cert(raw,host,ref):
    report=ci.inspect(raw,host,ref)
    if not report['exact_dns_san']: raise ValueError('SAN exacto requerido en campaña CT')
    cert=x509.load_der_x509_certificate(ae.der_bytes(raw))
    now=datetime.now(timezone.utc)
    if not cert.not_valid_before_utc<=now<=cert.not_valid_after_utc: raise ValueError('Certificado fuera de intervalo de vigencia declarado')
    try: cert.extensions.get_extension_for_oid(ExtensionOID.PRECERT_POISON)
    except x509.ExtensionNotFound: pass
    else: raise ValueError('Precertificado CT no elegible')
    return report


def check_policy(root, offline, cat, sector, pid):
    p=ae.get(offline,'policies',pid); ae.check_policy(p,cat,sector)
    if p['source_origin']!=SOURCE: raise ValueError('Política de importación no corresponde a la fuente CT')
    g=ae.get(root,'policies',pid2(root,pid))
    if g!={'engine':ENGINE,'offline_policy_sha256':pid,'source_origin':SOURCE,'sector':sector,'catalogue_sha256':cat['source_sha256'],'expires_at':g.get('expires_at')}:
        raise ValueError('Política de adquisición inválida')
    if datetime.fromisoformat(g['expires_at'])<=datetime.now(timezone.utc): raise ValueError('Política expirada; requiere nueva revisión')
    if (offline/'revoked'/pid).exists() or (offline/'STOP').exists() or (root/'STOP').exists(): raise ValueError('Adquisición suspendida o revocada')


def pid2(root,pid):
    return ae.key(ae.read(a.private_dir(root/'bindings',False)/ae.key(pid))['global_policy_sha256'])


def register(root,offline,cat,sector,reviewer,reference,basis,confirmed):
    p=ae.policy(cat,sector,SOURCE,reviewer,reference,basis,confirmed)
    pid=ae.store(offline,'policies',p)
    g={'engine':ENGINE,'offline_policy_sha256':pid,'source_origin':SOURCE,'sector':sector,'catalogue_sha256':cat['source_sha256'],'expires_at':(datetime.now(timezone.utc)+timedelta(days=30)).isoformat()}
    gid=ae.store(root,'policies',g)
    a.write_atomic(a.private_dir(root/'bindings')/pid,a.canonical({'global_policy_sha256':gid}))
    return {'policy_sha256':pid,**g,'publication_enabled':False}


def eligible(view,summary):
    imported=set(summary['offline_artifact_hostnames'])
    return [i['hostname'] for i in view['items'] if i['hostname'] not in imported and i['status'] not in ('VERIFIED_CERTIFICATE','POLICY_EXCLUDED','CONTROL_ENDPOINT_EXCLUDED')]


def reserve(root,now):
    folder=a.private_dir(root/'requests'); recent=[]
    for p in folder.glob('*.json'):
        record=ae.get(root,'requests',p.stem); stamp=datetime.fromisoformat(record['at'])
        if stamp>now: raise ValueError('Reloj retrocedió; revisar reservas')
        if stamp>now-timedelta(hours=24): recent.append(stamp)
    if len(recent)>=MAX_REQUESTS_24H: raise ValueError('Cupo CT agotado en ventana de 24h')
    if recent:
        wait=MIN_INTERVAL-(now-max(recent)).total_seconds()
        if wait>0: time.sleep(wait)
    now=datetime.now(timezone.utc)
    ae.store(root,'requests',{'at':now.isoformat(),'source_origin':SOURCE})


def terminal_attempts(root,cat,sector):
    attempts=a.private_dir(root/'attempts'); done=set()
    for p in attempts.glob('*.json'):
        row=ae.get(root,'attempts',p.stem)
        if row['catalogue_sha256']==cat['source_sha256'] and row['sector']==sector and row['state'] in ('NO_MATCH','NO_ELIGIBLE_CERTIFICATE'):
            done.add(row['hostname'])
    return done


def run(root,offline,cat,view,summary,pid,limit):
    if type(limit) is not int or not 1<=limit<=MAX_DOMAINS_RUN: raise ValueError('Lote CT: 1–50 dominios')
    sector=view['sector']; check_policy(root,offline,cat,sector,pid)
    if summary['rejected_records_or_batches'] or view['rejected_pilot_records_or_batches'] or view['stopped']: raise ValueError('Historial rechazado o piloto suspendido; revisión requerida')
    # Terminal attempts remain visible. No automatic retry of empty/invalid results.
    done=terminal_attempts(root,cat,sector)
    results=[]; calls=0; blocked=None
    def request(query,cap):
        nonlocal calls
        check_policy(root,offline,cat,sector,pid); reserve(root,datetime.now(timezone.utc)); check_policy(root,offline,cat,sector,pid)
        calls+=1; return fetch(query,cap)
    for host in [h for h in eligible(view,summary) if h not in done][:limit]:
        row={'engine':ENGINE,'collector_revision':REVISION,'candidate_diagnostics':[],'hostname':host,'sector':sector,'catalogue_sha256':cat['source_sha256'],'policy_sha256':pid,'started_at':ae.now()}
        try:
            raw,url=request({'q':host,'output':'json','exclude':'expired'},MAX_SEARCH)
            row['search_sha256']=retain_response(root,raw,MAX_SEARCH); row['search_ref']=url
            ids=candidates(raw,host); row['candidate_ids']=ids
            row['state']='NO_MATCH' if not ids else 'NO_ELIGIBLE_CERTIFICATE'
            for i in ids:
                cert,ref=request({'d':str(i)},ci.MAX_CERT)
                diagnostic={'candidate_id':i,'source_ref':ref,'response_sha256':retain_response(root,cert,ci.MAX_CERT)}
                row['candidate_diagnostics'].append(diagnostic)
                try: report=validate_cert(cert,host,ref)
                except ValueError as exc:
                    diagnostic.update(state='REJECTED',**rejection(exc)); continue
                diagnostic['state']='VALIDATED_ARTIFACT'
                folder=a.private_dir(root/'input'); h=a.sha(cert); filename=h+'.cer'; path=folder/filename
                if path.exists():
                    if a.private_read(path,ci.MAX_CERT)!=cert: raise ValueError('Objeto de entrada corrupto')
                else: a.write_atomic(path,cert)
                item={'hostname':host,'file':filename,'source_ref':ref,'sha256':h}
                check_policy(root,offline,cat,sector,pid)
                result=ae.process(offline,cat,pid,[item],folder)
                if result['completed']!=1: raise ValueError('Importación no completada')
                row.update(state='IMPORTED',certificate_der_sha256=report['certificate_der_sha256'],batch_sha256=result['batch_sha256'],source_ref=ref); break
        except SourceHTTPError as exc:
            row.update(state='PAUSED',reason=str(exc),http_status=exc.status,http_ref=exc.ref,
                       http_body_sha256=retain_response(root,exc.body,MAX_ERROR_BODY),http_body_truncated=exc.truncated)
            blocked=row['reason']
        except (ValueError,OSError,RuntimeError,TypeError,KeyError) as exc:
            row.update(state='PAUSED',reason=str(exc)[:250]); blocked=row['reason']
        row['finished_at']=ae.now(); ae.store(root,'attempts',row); results.append(row)
        print(f"{host}: {row['state']}",file=__import__('sys').stderr,flush=True)
        if blocked: break
    return {'engine':ENGINE,'sector':sector,'attempts':len(results),'states':dict(Counter(r['state'] for r in results)),'network_calls':calls,'blocked':blocked,'publication_enabled':False,'llm_calls':0,'results':results}


def diagnostics(root,cat,sector):
    """Offline review of immutable attempts, including legacy missing diagnostics."""
    records=[]
    for path in a.private_dir(root/'attempts').glob('*.json'):
        row=ae.get(root,'attempts',path.stem)
        if row['catalogue_sha256']!=cat['source_sha256'] or row['sector']!=sector: continue
        refs=[]
        for name,cap in [('search_sha256',MAX_SEARCH),('http_body_sha256',MAX_ERROR_BODY)]:
            if name in row: refs.append((row[name],cap))
        for item in row.get('candidate_diagnostics',[]): refs.append((item['response_sha256'],ci.MAX_CERT))
        checked=[]
        for digest,cap in refs:
            blob=a.private_dir(root/'responses')/ae.key(digest)
            if not blob.exists(): state='NOT_RETAINED' if 'collector_revision' not in row else 'MISSING'
            else: state='VERIFIED' if a.sha(a.private_read(blob,cap))==digest else 'CORRUPT'
            checked.append({'sha256':digest,'state':state})
        records.append({'attempt_sha256':path.stem,**row,'response_integrity':checked,
                        'review_required':row['state']!='IMPORTED'})
    return {'engine':ENGINE,'collector_revision':REVISION,'sector':sector,
            'attempts':sorted(records,key=lambda r:r['started_at']),
            'network_calls':0,'llm_calls':0,'publication_enabled':False}


def main():
    p=argparse.ArgumentParser(description=__doc__); subs=p.add_subparsers(dest='cmd',required=True)
    for name in ('status','policy-register','run','diagnostics'):
        q=subs.add_parser(name); q.add_argument('--csv',default='examples/institutions.csv'); q.add_argument('--sector',choices=ORDER,default='FINTECH')
        if name=='policy-register':
            for arg in ('reviewer','reference','basis'): q.add_argument('--'+arg,required=True)
            q.add_argument('--confirm-reviewed-source',action='store_true')
        if name=='run': q.add_argument('--policy',required=True); q.add_argument('--limit',type=int,default=10)
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo modo research')
        instance=a.private_dir(Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance')),False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
        with a.locked(instance/'global-certificates') as root, a.locked(instance/'autonomous-evidence') as offline:
            if args.cmd=='policy-register': result=register(root,offline,cat,args.sector,args.reviewer,args.reference,args.basis,args.confirm_reviewed_source)
            else:
                view=sc.coverage(cat,sc.snapshot(instance,datetime.now(timezone.utc)),args.sector); summary=ae.status(offline,cat,view)
                if args.cmd=='run': result=run(root,offline,cat,view,summary,args.policy,args.limit)
                elif args.cmd=='diagnostics': result=diagnostics(root,cat,args.sector)
                else: result={'engine':ENGINE,'source_origin':SOURCE,'sector_order':ORDER,'eligible_pending':len(set(eligible(view,summary))-terminal_attempts(root,cat,args.sector)),'terminal_no_result':len(set(eligible(view,summary))&terminal_attempts(root,cat,args.sector)),'max_requests_24h':MAX_REQUESTS_24H,'minimum_interval_seconds':MIN_INTERVAL,'network_calls':0,'coverage':summary}
        print(json.dumps(result,indent=2,ensure_ascii=False))
        return 2 if args.cmd=='run' and result['blocked'] else 0
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc: p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': raise SystemExit(main())
