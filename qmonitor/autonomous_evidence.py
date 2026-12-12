"""Private, offline certificate intake with immutable reviewed policies and resumable batches."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from . import attestation as a, campaign, core, certificate_intelligence as ci
from . import sector_certificates as sc, public_tls_pilot as pilot

ENGINE = 'AUTONOMOUS-EVIDENCE-1.0'
MAX_JSON = 4_000_000
HEX = re.compile('[0-9a-f]{64}')


def now(): return datetime.now(timezone.utc).isoformat()


def digest(obj): return a.sha(a.canonical(obj))


def read(path): return a.parse(a.private_read(path, MAX_JSON))


def key(s):
    if not isinstance(s,str) or not HEX.fullmatch(s): raise ValueError('SHA-256 inválido')
    return s


def origin(url):
    if not isinstance(url,str) or not core.valid_url(url) or len(url)>350 or any(c.isspace() for c in url):
        raise ValueError('Referencia HTTPS inválida')
    p=urlsplit(url)
    return 'https://'+p.hostname.lower()


def policy(cat, sector, source_origin, reviewer, reference, basis, confirmed):
    if confirmed is not True: raise ValueError('Revisión real de fuente y reutilización requerida')
    if sector not in {r['sector'] for r in cat['enabled']}: raise ValueError('Sector inválido')
    if origin(source_origin)!=source_origin: raise ValueError('Origen exacto HTTPS, sin ruta ni puerto')
    return {'engine':ENGINE,'kind':'OFFLINE_CERTIFICATE_SOURCE_POLICY','catalogue_sha256':cat['source_sha256'],
            'sector':sector,'source_origin':source_origin,'reviewer':pilot.text(reviewer),
            'reference':pilot.text(reference),'basis':pilot.text(basis),'created_at':now(),
            'network_execution_enabled':False,'publication_enabled':False}


def store(root, sub, data):
    directory=a.private_dir(root/sub)
    h=digest(data); path=directory/(h+'.json')
    if path.exists():
        if read(path)!=data: raise ValueError('Colisión o corrupción de registro')
    else: a.write_atomic(path,a.canonical(data))
    return h


def get(root, sub, h):
    directory=a.private_dir(root/sub,False)
    v=read(directory/(key(h)+'.json'))
    if digest(v)!=h: raise ValueError('Integridad de registro inválida')
    return v


def check_policy(p,cat,sector):
    if (p['engine']!=ENGINE or p['kind']!='OFFLINE_CERTIFICATE_SOURCE_POLICY' or
        p['catalogue_sha256']!=cat['source_sha256'] or p['sector']!=sector or
        p['network_execution_enabled'] is not False or p['publication_enabled'] is not False):
        raise ValueError('Política fuera del alcance o catálogo modificado')
    if origin(p['source_origin'])!=p['source_origin']: raise ValueError('Origen inválido')
    for k in ('reviewer','reference','basis'): pilot.text(p[k])


def validate_items(cat, p, items):
    if not isinstance(items,list) or not 1<=len(items)<=1000: raise ValueError('Lote local: 1–1000 archivos')
    seen=set()
    for row in items:
        if not isinstance(row,dict) or set(row)!= {'hostname','file','source_ref','sha256'}: raise ValueError('Item inválido')
        h=row['hostname']; f=row['file']
        if not core.valid_domain(h) or not any(r['enabled'] and r['sector']==p['sector'] for r in cat['groups'].get(h,[])): raise ValueError('Dominio fuera de catálogo/sector')
        if not isinstance(f,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,200}\.(?:der|pem|cer|crt)',f) or f.startswith('.'): raise ValueError('Nombre de archivo simple requerido')
        if origin(row['source_ref'])!=p['source_origin']: raise ValueError('Fuente fuera de política')
        key(row['sha256'])
        identity=(h,row['sha256'],row['source_ref'])
        if identity in seen: raise ValueError('Item duplicado')
        seen.add(identity)


def put_blob(root,sub,raw):
    folder=a.private_dir(root/sub); h=a.sha(raw); path=folder/h
    if path.exists():
        if a.private_read(path,ci.MAX_CERT)!=raw: raise ValueError('Objeto existente corrupto')
    else: a.write_atomic(path,raw)
    return h


def read_blob(root,sub,h):
    path=a.private_dir(root/sub,False)/key(h)
    raw=a.private_read(path,ci.MAX_CERT)
    if a.sha(raw)!=h: raise ValueError('Objeto corrupto')
    return raw


def der_bytes(raw):
    cert=x509.load_pem_x509_certificate(raw) if raw.lstrip().startswith(b'-----BEGIN') else x509.load_der_x509_certificate(raw)
    return cert.public_bytes(serialization.Encoding.DER)


def check_receipt(root,r,batch,index):
    item=batch['items'][index]
    if (r['engine']!=ENGINE or r['batch_sha256']!=digest(batch) or r['index']!=index or r['item']!=item or
        r['publication_enabled'] is not False or r['tls_handshake_observed'] is not False): raise ValueError('Recibo fuera de alcance')
    raw=read_blob(root,'originals',item['sha256']); der=read_blob(root,'der',r['der_sha256'])
    if ci.verify(raw,r['inspection'])['status']!='REPLAY_PASS' or der_bytes(raw)!=der or r['inspection']['certificate_der_sha256']!=r['der_sha256'] or r['inspection']['hostname']!=item['hostname'] or r['inspection']['source_ref_declared']!=item['source_ref']:
        raise ValueError('Recibo no reproducible')
    return r


def process(root,cat,policy_id,items,folder):
    p=get(root,'policies',policy_id); check_policy(p,cat,p['sector']); validate_items(cat,p,items)
    if (root/'STOP').exists(): raise ValueError('Importación suspendida')
    if (root/'revoked'/policy_id).exists(): raise ValueError('Política revocada')
    batch={'engine':ENGINE,'policy_sha256':policy_id,'catalogue_sha256':cat['source_sha256'],'sector':p['sector'],'items':items}
    bid=store(root,'batches',batch); receipts=a.private_dir(root/'receipts'); dest=a.private_dir(receipts/bid)
    counts=Counter(); errors=[]
    for i,item in enumerate(items):
        if (root/'STOP').exists() or (root/'revoked'/policy_id).exists(): break
        path=dest/(str(i)+'.json')
        if path.exists():
            check_receipt(root,read(path),batch,i); counts['already_completed']+=1; continue
        try:
            raw=a.private_read(folder/item['file'],ci.MAX_CERT)
            if a.sha(raw)!=item['sha256']: raise ValueError('Hash de entrada no coincide')
            inspection=ci.inspect(raw,item['hostname'],item['source_ref']); der=der_bytes(raw)
            put_blob(root,'originals',raw); dh=put_blob(root,'der',der)
            r={'engine':ENGINE,'batch_sha256':bid,'index':i,'item':item,'der_sha256':dh,'inspection':inspection,'imported_at':now(),'publication_enabled':False,'tls_handshake_observed':False}
            check_receipt(root,r,batch,i); a.write_atomic(path,a.canonical(r)); counts['imported']+=1
        except (ValueError,OSError,TypeError,RuntimeError) as exc:
            counts['pending_error']+=1; error={'index':i,'reason':str(exc)[:300]}
            errors.append(error); store(root,'errors',{'batch_sha256':bid,'at':now(),**error})
    return {'batch_sha256':bid,'total':len(items),'counts':dict(counts),'errors':errors,'completed':counts['imported']+counts['already_completed'],'network_calls':0,'llm_calls':0,'publication_enabled':False}


def status(root,cat,view):
    sector=view['sector']; hosts={i['hostname'] for i in view['items']}; imported=set(); ders=set(); records=0; rejected=0; historical=0; pending=0; algs=Counter()
    batches=root/'batches'
    if batches.exists():
        a.private_dir(batches,False)
        for path in sorted(batches.glob('*.json')):
            try:
                batch=get(root,'batches',path.stem); p=get(root,'policies',batch['policy_sha256'])
                if batch['catalogue_sha256']!=cat['source_sha256'] or (root/'revoked'/batch['policy_sha256']).exists(): historical+=1; continue
                if batch['sector']!=sector: continue
                check_policy(p,cat,sector); validate_items(cat,p,batch['items'])
                dest=root/'receipts'/path.stem
                if dest.exists(): a.private_dir(root/'receipts',False); a.private_dir(dest,False)
                for i,item in enumerate(batch['items']):
                    receipt=dest/(str(i)+'.json')
                    if not receipt.exists(): pending+=1; continue
                    try:
                        r=check_receipt(root,read(receipt),batch,i); imported.add(item['hostname']); ders.add(r['der_sha256']); records+=1; algs[r['inspection']['subject_public_key']['algorithm'] or 'UNRECOGNIZED']+=1
                    except (ValueError,OSError,KeyError,TypeError,RuntimeError): rejected+=1
            except (ValueError,OSError,KeyError,TypeError,RuntimeError): rejected+=1
    tls={i['hostname'] for i in view['items'] if i['status']=='VERIFIED_CERTIFICATE'}
    return {'engine':ENGINE,'sector':sector,'catalogue_sha256':cat['source_sha256'],'unique_domains':len(hosts),
            'signed_tls_domains':len(tls),'offline_artifact_hostnames':sorted(imported),'offline_artifact_domains':len(imported),'offline_unique_der':len(ders),'offline_receipts':records,
            'offline_subject_algorithm_receipts':dict(algs),'domains_with_either_evidence':len(tls|imported),'domains_without_either_evidence':len(hosts-(tls|imported)),
            'pending_batch_items':pending,'rejected_records_or_batches':rejected,'historical_or_revoked_batches':historical,
            'pilot_states':view['states'],'remaining_24h_slots':view['remaining_24h_slots'],'stopped':(root/'STOP').exists(),
            'network_calls':0,'llm_calls':0,'publication_enabled':False,
            'limitations':['OFFLINE_ARTIFACT_SOURCE_DECLARED_NOT_AUTHENTICATED','NO_CHAIN_REVOCATION_CT_OR_TLS_VERIFICATION_FOR_IMPORTS','NO_DEPLOYMENT_OR_POPULATION_INFERENCE','PILOT_POLICY_UNCHANGED']}


def main():
    parser=argparse.ArgumentParser(description=__doc__); sub=parser.add_subparsers(dest='cmd',required=True)
    for name in ('status','queue','policy-register','import-batch','policy-revoke'):
        p=sub.add_parser(name); p.add_argument('--csv',default='examples/institutions.csv'); p.add_argument('--sector',default='FINTECH')
        if name=='queue': p.add_argument('--out',required=True)
        if name=='policy-register':
            for x in ('source-origin','reviewer','reference','basis'): p.add_argument('--'+x,required=True)
            p.add_argument('--confirm-reviewed-source',action='store_true')
        if name=='import-batch':
            for x in ('policy','manifest','folder'): p.add_argument('--'+x,required=True)
        if name=='policy-revoke': p.add_argument('--policy',required=True)
    args=parser.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo modo research')
        instance=a.private_dir(Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance')),False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
        with a.locked(instance/'autonomous-evidence') as root:
            if args.cmd=='policy-register':
                p=policy(cat,args.sector,args.source_origin,args.reviewer,args.reference,args.basis,args.confirm_reviewed_source); result={'policy_sha256':store(root,'policies',p),**p}
            elif args.cmd=='policy-revoke':
                p=get(root,'policies',args.policy); dest=a.private_dir(root/'revoked')/args.policy
                if not dest.exists(): a.write_atomic(dest,a.canonical({'revoked_at':now()}))
                result={'policy_sha256':args.policy,'revoked':True}
            elif args.cmd=='import-batch':
                p=get(root,'policies',args.policy); check_policy(p,cat,args.sector)
                result=process(root,cat,args.policy,read(Path(args.manifest)),a.private_dir(Path(args.folder),False))
            else:
                view=sc.coverage(cat,sc.snapshot(instance,datetime.now(timezone.utc)),args.sector)
                result=status(root,cat,view)
                if args.cmd=='queue':
                    # All status labels are inherited from the existing pilot; this is not a network plan.
                    imported=set(result['offline_artifact_hostnames'])
                    items=[{**i,'offline_artifact_available':i['hostname'] in imported,'needs_certificate_evidence':i['hostname'] not in imported and i['status']!='VERIFIED_CERTIFICATE'} for i in view['items']]
                    result={'engine':ENGINE,'catalogue_sha256':cat['source_sha256'],'sector':args.sector,'created_at':now(),'items':items,'network_execution_enabled':False,'publication_enabled':False}
                    a.write_atomic(Path(args.out),a.canonical(result)); result={'queue_sha256':digest(result),'items':len(view['items']),'output':args.out,'network_execution_enabled':False}
        print(json.dumps(result,indent=2,ensure_ascii=False))
        if args.cmd=='import-batch' and result['completed']!=result['total']: return 2
        return 0
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc: parser.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': raise SystemExit(main())
