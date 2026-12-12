"""Offline catalogue planner and automatic certificate acquisition on I-314's own endpoints only."""
import argparse
import json
import os
import socket
import ssl
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from . import attestation as a, campaign, certificate_intelligence as ci, field_observation as field
from . import native_observation as n

LEGACY_ENGINE = 'CERTIFICATE-ACQUISITION-1.0'
ENGINE = 'CERTIFICATE-ACQUISITION-1.1'
SCOPE = 'I314_OWN_PUBLIC_ENDPOINT_PILOT'
HOSTS = field.TARGETS
MAX_REPORT = 1_000_000


def plan(raw):
    cat = campaign.catalogue(raw)
    groups = cat['groups']
    domains = sorted({r['domain'] for r in cat['enabled']})
    items = []
    for host in domains:
        rows = groups[host]
        items.append({'hostname':host, 'port':443,
                      'enabled_institution_ids':sorted(r['id'] for r in rows if r['enabled']),
                      'all_countries':sorted({r['country'] for r in rows}),
                      'all_institution_ids':sorted(r['id'] for r in rows),
                      'state':'BLOCKED_EXTERNAL_SCOPE'})
    return {'engine':ENGINE,'scope':'OFFLINE_PLAN_ONLY','catalogue_sha256':cat['source_sha256'],
            'institutions':len(cat['enabled']),'unique_domains':len(items),
            'shared_domains':sum(len(r['all_institution_ids'])>1 for r in items),
            'items':items,'network_calls':0,'llm_calls':0,'publication_enabled':False,
            'network_execution_enabled':False}


def context(ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name = False
    ctx.load_verify_locations(cadata=ca.decode('ascii'))
    return ctx


def _handshake(ctx, hostname, address, port):
    # Internal primitive. Callers must establish scope before invoking it.
    with socket.create_connection((address,port),timeout=10) as sock:
        with ctx.wrap_socket(sock,server_hostname=hostname) as tls:
            raw=tls.getpeercert(binary_form=True)
            if not raw or len(raw)>ci.MAX_CERT:
                raise ValueError('Certificado ausente o excede límite')
            return raw, tls.version(), tls.cipher()[0]


def acquire(host, confirmed, ref):
    field.authorize(host,confirmed,ref)
    ca=field.CA_BUNDLE.read_bytes()
    if not ca or len(ca)>8_000_000: raise ValueError('Bundle CA inválido')
    ctx=context(ca)
    started=n.now()
    raw=None; protocol=None; cipher=None; state='DNS_FAILED'; failure=None; inspection=None; address=None
    attempts=0; inspection_error=None
    try:
        addresses=field.resolve(host)
        address=str(field.public_address(addresses[0]))
        attempts=1; state='TLS_FAILED'
        raw,protocol,cipher=_handshake(ctx,host,address,443)
        state='CAPTURED_UNCLASSIFIED'
        try:
            inspection=ci.inspect(raw,host,'https://'+host+'/')
            state='CLASSIFIED'
        except (ValueError,TypeError) as exc:
            failure='OFFLINE_INSPECTION_REJECTED'; inspection_error=str(exc)[:300]
    except (OSError,ValueError,TimeoutError,RuntimeError) as exc:
        failure=type(exc).__name__
    body={'engine':ENGINE,'schema':1,'scope':SCOPE,'hostname':host,'port':443,
          'authorization_ref':ref,'started_at':started,'finished_at':n.now(),
          'client_openssl':ssl.OPENSSL_VERSION,'client_profile':'PYTHON_SSL_TLS_CLIENT_MIN_TLS1_2',
          'ca_bundle_sha256':n.sha(ca),'selected_address':address,'session_attempts':attempts,
          'state':state,'failure':failure,'inspection_error':inspection_error,'certificate_sha256':n.sha(raw) if raw else None,
          'verified_tls_session':raw is not None,'tls_version':protocol,'cipher':cipher,
          'inspection':inspection,'http_requests':0,'llm_calls':0,
          'institutional_evidence':False,'publication_eligible':False,
          'limitations':['LOCAL_TRUST_AT_CAPTURE','NO_REVOCATION_CHECK','NO_KEY_EXCHANGE_OR_HANDSHAKE_SIGNATURE_INFERENCE','NO_ORIGIN_OR_PROVIDER_INFERENCE','CHECKSUM_NOT_SIGNATURE']}
    return raw,{**body,'report_sha256':n.sha(n.canonical(body))}


def verify_record(report,raw):
    body=dict(report); digest=body.pop('report_sha256')
    if n.sha(n.canonical(body))!=digest: raise ValueError('Hash de informe inválido')
    if (body['engine'] not in (ENGINE,LEGACY_ENGINE) or body['scope']!=SCOPE or body['schema']!=1 or
        body['publication_eligible'] is not False or body['institutional_evidence'] is not False or
        body['port']!=443 or body['http_requests']!=0 or body['llm_calls']!=0):
        raise ValueError('Alcance inválido')
    field.authorize(body['hostname'],True,body['authorization_ref'])
    ci_engine = ci.LEGACY_ENGINE if body['engine']==LEGACY_ENGINE else ci.ENGINE
    if body['engine']==ENGINE:
        if 'inspection_error' not in body: raise ValueError('Detalle de inspección ausente')
        if body['state']!='CAPTURED_UNCLASSIFIED' and body['inspection_error'] is not None: raise ValueError('Detalle de inspección inesperado')
    if body['session_attempts'] not in (0,1): raise ValueError('Intentos inválidos')
    for key in ('started_at','finished_at'):
        t=datetime.fromisoformat(body[key]);
        if t.utcoffset() is None or t.utcoffset().total_seconds()!=0: raise ValueError('Fecha UTC requerida')
    if not datetime.fromisoformat(body['started_at'])<=datetime.fromisoformat(body['finished_at'])<=datetime.now(timezone.utc): raise ValueError('Cronología inválida')
    if body['session_attempts']==1: field.public_address(body['selected_address'])
    elif body['selected_address'] is not None: raise ValueError('Dirección inesperada')
    if raw is None:
        if body['state'] not in ('DNS_FAILED','TLS_FAILED') or body['verified_tls_session'] is not False or any(body[k] is not None for k in ('certificate_sha256','inspection','tls_version','cipher')): raise ValueError('Fallo inconsistente')
        if (body['state']=='DNS_FAILED')!=(body['session_attempts']==0): raise ValueError('Estado inconsistente')
    else:
        if body['certificate_sha256']!=n.sha(raw) or body['verified_tls_session'] is not True or body['session_attempts']!=1: raise ValueError('Artefacto inconsistente')
        if body['state']=='CLASSIFIED':
            if body['inspection']['engine']!=ci_engine: raise ValueError('Versión de inspección inconsistente')
            if ci.verify(raw,body['inspection'])['status']!='REPLAY_PASS': raise ValueError('Reclasificación inválida')
            if body['inspection']['hostname']!=body['hostname'] or body['inspection']['source_ref_declared']!='https://'+body['hostname']+'/': raise ValueError('Identidad inconsistente')
        elif body['state']=='CAPTURED_UNCLASSIFIED' and body['inspection'] is None:
            try: ci.inspect(raw,body['hostname'],'https://'+body['hostname']+'/',engine=ci_engine)
            except (ValueError,TypeError) as exc:
                if body['engine']==ENGINE and body['inspection_error']!=str(exc)[:300]: raise ValueError('Detalle de inspección inconsistente')
            else: raise ValueError('Clasificación omitida')
        else: raise ValueError('Estado de captura inválido')
    return True


def archive(root,host,confirmed,ref):
    field.authorize(host,confirmed,ref)
    # Reserve a new private run directory before any network operation.
    with a.locked(root) as store:
        dest=Path(tempfile.mkdtemp(prefix='run-',dir=store))
        raw,report=acquire(host,confirmed,ref)
        verify_record(report,raw)
        if raw is not None: a.write_atomic(dest/'certificate.der',raw)
        a.write_atomic(dest/'report.json',n.canonical(report)+b'\n')
    return {'directory':str(dest),'hostname':host,'state':report['state'],
            'certificate_sha256':report['certificate_sha256'],'tls_version':report['tls_version'],
            'cipher':report['cipher'],'inspection':report['inspection'],'failure':report['failure'],
            'session_attempts':report['session_attempts'],'inspection_error':report.get('inspection_error'),'publication_eligible':False}


def history(root):
    rows=[]; rejected=0; seen=set(); duplicates=0; reclassified=[]
    if root.exists():
        a.private_dir(root,False)
        for dest in sorted(root.glob('run-*')):
            try:
                a.private_dir(dest,False)
                report=a.parse(a.private_read(dest/'report.json',MAX_REPORT))
                raw=a.private_read(dest/'certificate.der',ci.MAX_CERT) if (dest/'certificate.der').exists() else None
                verify_record(report,raw)
                if report['report_sha256'] in seen: duplicates+=1; continue
                seen.add(report['report_sha256']); rows.append(report)
                if report['engine']==LEGACY_ENGINE and report['state']=='CAPTURED_UNCLASSIFIED':
                    try:
                        derived=ci.inspect(raw,report['hostname'],'https://'+report['hostname']+'/')
                    except (ValueError,TypeError): pass
                    else: reclassified.append({'hostname':report['hostname'],'original_report_sha256':report['report_sha256'],
                        'original_state':report['state'],'derived_state':'CLASSIFIED_OFFLINE_REPLAY',
                        'inspection':derived})
            except (ValueError,OSError,KeyError,TypeError,OverflowError): rejected+=1
    byhost=defaultdict(list)
    for row in rows: byhost[row['hostname']].append(row)
    changes=[]
    for host,observations in sorted(byhost.items()):
        captures=sorted((r for r in observations if r['verified_tls_session']),key=lambda r:(r['finished_at'],r['report_sha256']))
        times=Counter(r['finished_at'] for r in captures)
        for prev,cur in zip(captures,captures[1:]):
            if times[prev['finished_at']]>1 or times[cur['finished_at']]>1: continue
            if prev['client_profile']!=cur['client_profile'] or prev['client_openssl']!=cur['client_openssl'] or prev['ca_bundle_sha256']!=cur['ca_bundle_sha256']: continue
            if prev['certificate_sha256']!=cur['certificate_sha256']:
                changes.append({'hostname':host,'previous_at':prev['finished_at'],'current_at':cur['finished_at'],
                                'previous_sha256':prev['certificate_sha256'],'current_sha256':cur['certificate_sha256'],
                                'state':'DIFFERENT_OBSERVED_CERTIFICATE_NOT_PROOF_OF_ROTATION'})
    return {'engine':ENGINE,'scope':SCOPE,'verified_record_count':len(rows),'rejected_or_incomplete':rejected,'duplicate_reports':duplicates,
            'states':dict(Counter(r['state'] for r in rows)),'hosts_with_capture':sorted({r['hostname'] for r in rows if r['verified_tls_session']}),
            'offline_reclassifications':reclassified,'observed_certificate_changes':changes,'network_calls':0,'llm_calls':0,'publication_enabled':False,
            'integrity_only_not_attestation':True}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('status'); sub.add_parser('history')
    q=sub.add_parser('plan'); q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--out')
    q=sub.add_parser('run-own');q.add_argument('--confirm-own',action='store_true');q.add_argument('--authorization-ref',required=True)
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo modo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        root=instance/'certificate-acquisition'
        if args.cmd=='status': result={'engine':ENGINE,'own_pilot_hosts':list(HOSTS),'catalogue_network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}
        elif args.cmd=='plan':
            result=plan(a.read_limited(args.csv,campaign.MAX_CSV))
            if args.out: n.write_report(Path(args.out),result)
            result={k:v for k,v in result.items() if k!='items'}
        elif args.cmd=='history': result=history(root)
        else:
            for host in HOSTS: field.authorize(host,args.confirm_own,args.authorization_ref)
            a.private_dir(instance,False)
            result={'engine':ENGINE,'scope':SCOPE,'results':[archive(root,host,args.confirm_own,args.authorization_ref) for host in HOSTS],
                    'catalogue_network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}
        print(json.dumps(result,indent=2,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc: p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': main()
