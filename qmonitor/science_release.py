"""Explicit, offline publication of source-separated descriptive endpoint aggregates."""
import argparse
import csv
import io
import json
import os
from pathlib import Path
from itertools import product
from . import attestation as a, open_data as od, public_evidence as pe, native_ledger as l, core

SCHEMA='Q-MONITOR-314/scientific-release/1'
SCOPE='DESCRIPTIVE_ENDPOINT_AGGREGATES'
MIN_DOMAINS=10
MIN_CONCLUSIVE=5
LIMIT=4_000_000
SOURCES=('native','imported')
COUNTS=('domains','exchange_conclusive','exchange_hybrid','auth_conclusive','auth_ml_dsa','hybrid_joint','hybrid_classical_auth')
LIMITATIONS=['NONPROBABILITY_SAMPLE','ENDPOINT_NOT_INSTITUTION','IMPORTED_ASSERTIONS_NOT_NATIVE_CAPTURE','NO_POOLED_ADOPTION','UNTRUSTED_TIMESTAMPS','LOCAL_TRUST_AT_RELEASE','SMALL_CELL_SUPPRESSION_NOT_ANONYMITY']


def path(instance): return Path(instance)/'public'/'science-release.json'


def aggregate(domains,selected):
    from . import advanced_science as s
    v=s.cell(domains,selected)
    n=len(domains); x=v['MCI_exchange']['numerator']; y=v['MCI_authentication']['numerator']; j=v['PQAG_hybrid_with_classical_auth']['denominator']
    # Suppress entire small cells and any nonzero small conclusive denominator.
    if n<MIN_DOMAINS or any(0<z<MIN_CONCLUSIVE for z in (x,y,j)):
        return {'status':'SUPPRESSED','counts':None}
    return {'status':'AVAILABLE' if x or y else 'NO_CONCLUSIVE_EVIDENCE','counts':dict(zip(COUNTS,(n,x,v['exchange']['hybrid'],y,v['authentication']['ml_dsa'],j,v['hybrid_with_classical_auth'])))}


def build(cat,base,native,imported,cut,days):
    from . import advanced_science as s
    if type(days)!=int or not 1<=days<=365: raise ValueError('Ventana inválida')
    if cut>l.now(): raise ValueError('Fecha futura')
    pc=base['dataset']['catalogue']; rows=cat['enabled']; domains={r['domain'] for r in rows}
    if cat['source_sha256']!=pc['source_sha256'] or len(rows)!=pc['enabled'] or len(domains)!=pc['unique_domains']: raise ValueError('Catálogo distinto al dataset firmado')
    groups={}
    for row in rows:
        for c,r,t in product(('',row['country']),('',row['region']),('',row['sector'])):
            groups.setdefault((c,r,t),set()).add(row['domain'])
    selections={name:s.select(records,domains,cut,days,name,cat['source_sha256'])[0] for name,records in zip(SOURCES,(native,imported))}
    cells=[{'country':c,'region':r,'sector':t,'sources':{name:aggregate(ds,selections[name]) for name in SOURCES}} for (c,r,t),ds in sorted(groups.items())]
    return {'schema':SCHEMA,'scope':SCOPE,'catalogue_version':base['version_id'],'catalogue_digest':pc['digest'],'as_of_utc':l.iso(cut),'window_days':days,'global_domains':len(domains),'cells':cells,'limitations':LIMITATIONS,'minimum_domains':MIN_DOMAINS,'minimum_conclusive':MIN_CONCLUSIVE}


def validate_content(d):
    if type(d)!=dict or set(d)!={'schema','scope','catalogue_version','catalogue_digest','as_of_utc','window_days','global_domains','cells','limitations','minimum_domains','minimum_conclusive'} or d['schema']!=SCHEMA or d['scope']!=SCOPE or d['limitations']!=LIMITATIONS or d['minimum_domains']!=MIN_DOMAINS or d['minimum_conclusive']!=MIN_CONCLUSIVE: raise ValueError('Contenido inválido')
    pe.check_pin(d['catalogue_version']); pe.check_pin(d['catalogue_digest']); l.time_value(d['as_of_utc'])
    n=d['global_domains']
    if type(n)!=int or not 1<=n<=20000 or type(d['window_days'])!=int or not 1<=d['window_days']<=365: raise ValueError('Totales inválidos')
    cells=d['cells']; seen=set()
    if type(cells)!=list or not 1<=len(cells)<=10000: raise ValueError('Celdas inválidas')
    for cell in cells:
        if type(cell)!=dict or set(cell)!={'country','region','sector','sources'}: raise ValueError('Celda inválida')
        c,r,t=(cell[k] for k in ('country','region','sector'))
        if any(type(x)!=str for x in (c,r,t)) or (c and c not in core.ISO_COUNTRIES) or (r and r not in core.REGIONS) or (t and t not in core.SECTORS) or (c,r,t) in seen: raise ValueError('Filtro inválido')
        seen.add((c,r,t)); src=cell['sources']
        if type(src)!=dict or set(src)!=set(SOURCES): raise ValueError('Fuentes inválidas')
        for v in src.values():
            if type(v)!=dict or set(v)!={'status','counts'}: raise ValueError('Estado inválido')
            q=v['counts']
            if v['status']=='SUPPRESSED' and q is None: continue
            if type(q)!=dict or set(q)!=set(COUNTS) or any(type(z)!=int or not 0<=z<=n for z in q.values()): raise ValueError('Recuentos inválidos')
            m,x,h,y,ml,j,g=(q[k] for k in COUNTS)
            if not MIN_DOMAINS<=m<=n or not 0<=h<=x<=m or not 0<=ml<=y<=m or not 0<=g<=j<=min(h,y) or any(0<z<MIN_CONCLUSIVE for z in (x,y,j)) or g>y-ml or j-g>ml: raise ValueError('Recuentos inconsistentes')
            if (c,r,t)==('','','') and m!=n: raise ValueError('Total global inconsistente')
            if v['status']!=('AVAILABLE' if x or y else 'NO_CONCLUSIVE_EVIDENCE'): raise ValueError('Estado inconsistente')
        available=[v['counts']['domains'] for v in src.values() if v['counts'] is not None]
        if len(set(available))>1: raise ValueError('Denominador no coincide')
    if ('','','') not in seen: raise ValueError('Falta total global')
    return d


def csv_bytes(content):
    validate_content(content); b=io.StringIO(newline=''); w=csv.writer(b,lineterminator='\n')
    w.writerow(('country','region','sector','source','status',*COUNTS))
    for cell in content['cells']:
        for source in SOURCES:
            v=cell['sources'][source]; q=v['counts']
            w.writerow([cell['country'],cell['region'],cell['sector'],source,v['status'],*[q[k] if q is not None else '' for k in COUNTS]])
    return b.getvalue().encode('utf-8')


def verify(raw,pin):
    pe.check_pin(pin)
    if len(raw)>LIMIT: raise ValueError('Publicación demasiado grande')
    e=a.parse(raw)
    if type(e)!=dict or set(e)!={'dataset','version_id','public_key_b64','signature_b64'}: raise ValueError('Formato inválido')
    d=e['dataset']
    if type(d)!=dict or set(d)!={'content','key_id','algorithm','canonicalization','released_at','csv_sha256','publication_approved','timestamp_trusted'} or d['algorithm']!=a.ALGORITHM or d['canonicalization']!=a.CANON or d['key_id']!=pin or d['publication_approved'] is not True or d['timestamp_trusted'] is not False: raise ValueError('Perfil inválido')
    content=validate_content(d['content'])
    if l.time_value(content['as_of_utc'])>l.time_value(d['released_at']) or a.sha(csv_bytes(content))!=d['csv_sha256'] or a.sha(a.canonical(d))!=e['version_id']: raise ValueError('Integridad inválida')
    pub=a.unb64(e['public_key_b64'])
    if len(pub)>4096 or pub!=a.run('pkey','-pubin','-pubout',data=pub) or a.key_id(pub)!=pin: raise ValueError('Clave incorrecta')
    a.verify_bytes(pub,a.canonical(d),a.unb64(e['signature_b64']))
    return e


def load(file,pin): return verify(od.read(file,LIMIT),pin)


def candidate(instance,csv_path,pin,cut,days):
    from . import campaign as c, campaign_evidence as ce
    base=od.load(od.path(instance),pin)
    cat=c.catalogue(a.read_limited(csv_path,c.MAX_CSV))
    return validate_content(build(cat,base,l.history(instance/'native-ledger',instance/'attestation'),ce.history(instance,cat),cut,days))


def publish(instance,csv_path,pin,cut,days,expected,reviewer,reason,approved=False,previous=None):
    if approved is not True: raise ValueError('Aprobación explícita requerida')
    pe.check_pin(expected); pe.check_pin(pin); reviewer=l.text(reviewer); reason=l.text(reason)
    root=instance/'science-release'; keys=instance/'attestation'; dest=path(instance)
    # Serialize with catalogue release and observation/exclusion writers; no public reads of private stores.
    with a.locked(root),a.locked(instance/'open-data'),a.locked(instance/'native-ledger'),a.locked(instance/'campaign-evidence'),a.locked(keys):
        # Empty campaign store must have its expected records directory.
        a.private_dir(instance/'campaign-evidence'/'records')
        content=candidate(instance,csv_path,pin,cut,days)
        if a.sha(a.canonical(content))!=expected: raise ValueError('Vista previa cambió; revisar nuevamente')
        if a.state(keys)['active']!=pin: raise ValueError('Clave no activa')
        if dest.exists() or dest.is_symlink():
            if previous is None or load(dest,pin)['version_id']!=previous: raise ValueError('Indicar versión anterior exacta')
        elif previous is not None: raise ValueError('No existe versión anterior')
        if dest.parent.is_symlink() or not dest.parent.is_dir(): raise ValueError('Directorio público inválido')
        kd=a.private_dir(a.private_dir(keys/'keys',False)/pin,False); pub=a.private_read(kd/'public.pem',100000); private=a.private_read(kd/'private.pem',100000)
        d={'content':content,'key_id':pin,'algorithm':a.ALGORITHM,'canonicalization':a.CANON,'released_at':l.iso(l.now()),'csv_sha256':a.sha(csv_bytes(content)),'publication_approved':True,'timestamp_trusted':False}
        v=a.sha(a.canonical(d)); e={'dataset':d,'version_id':v,'public_key_b64':a.b64(pub),'signature_b64':a.b64(a.sign_bytes(private,a.canonical(d)))}; raw=a.canonical(e); verify(raw,pin)
        a.write_atomic(a.private_dir(root/'versions')/(v+'.json'),raw)
        a.write_atomic(a.private_dir(root/'approvals')/(v+'.json'),a.canonical({'version_id':v,'preview_sha256':expected,'reviewer':reviewer,'reason':reason,'previous':previous}))
        a.write_atomic(dest,raw,replace=previous is not None)
    return {'version_id':v,'signature':'VALID','csv_sha256':d['csv_sha256'],'scope':SCOPE}


def withdraw(instance,pin,version,confirmed=False):
    if confirmed is not True: raise ValueError('Confirmación explícita requerida')
    with a.locked(instance/'science-release'):
        dest=path(instance)
        if load(dest,pin)['version_id']!=version: raise ValueError('Versión distinta')
        dest.unlink()
    return {'withdrawn':version}


def matches(e,base):
    content=e['dataset']['content']; cat=base['dataset']['catalogue']
    return content['catalogue_version']==base['version_id'] and content['catalogue_digest']==cat['digest'] and content['global_domains']==cat['unique_domains']


def indicators(e,c='',s='',region=''):
    content=e['dataset']['content']; cell=next((v for v in content['cells'] if (v['country'],v['region'],v['sector'])==(c,region,s)),None)
    out={}
    def ratio(n,d): return {'numerator':n,'denominator':d,'percent':round(100*n/d,4) if d else None}
    for source in SOURCES:
        v=cell['sources'][source] if cell else {'status':'EMPTY_OR_NOT_RELEASED','counts':None}; q=v['counts']; metrics=None
        if q is not None:
            m,x,h,y,ml,j,g=(q[k] for k in COUNTS)
            metrics={'MCI_exchange':ratio(x,m),'MCI_authentication':ratio(y,m),'PQAI_exchange_observed':ratio(h,x),'PQAI_authentication_observed':ratio(ml,y),'PQAG_hybrid_with_classical_auth':ratio(g,j)}
        out[source]={'status':v['status'],'metrics':metrics}
    return {'scope':SCOPE,'science_version_id':e['version_id'],'as_of_utc':content['as_of_utc'],'window_days':content['window_days'],'sources':out,'response_signed':False,'source_dataset_signed':True,'limitations':LIMITATIONS}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('preview','publish'):
        q=sub.add_parser(cmd); q.add_argument('--expect-key-id',required=True); q.add_argument('--csv',default='examples/institutions.csv'); q.add_argument('--days',type=int,default=30); q.add_argument('--as-of',required=cmd=='publish')
        if cmd=='publish':
            q.add_argument('--expect-preview-sha256',required=True); q.add_argument('--reviewer',required=True); q.add_argument('--reason',required=True); q.add_argument('--approve-public',action='store_true'); q.add_argument('--replace-version')
    q=sub.add_parser('verify'); q.add_argument('file'); q.add_argument('--expect-key-id',required=True); q.add_argument('--csv')
    q=sub.add_parser('withdraw'); q.add_argument('--expect-key-id',required=True); q.add_argument('--version',required=True); q.add_argument('--confirm-withdraw',action='store_true')
    v=p.parse_args(); instance=pe.instance_path()
    try:
        if v.cmd=='verify':
            e=load(v.file,v.expect_key_id); d=e['dataset'];
            if v.csv and a.sha(od.read(v.csv,LIMIT))!=d['csv_sha256']: raise ValueError('CSV no coincide')
            out={'signature':'VALID','version_id':e['version_id'],'csv_verified':bool(v.csv),'timestamp_trusted':False}
        else:
            if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo research')
            if v.cmd=='withdraw': out=withdraw(instance,v.expect_key_id,v.version,v.confirm_withdraw)
            else:
                cut=l.time_value(v.as_of) if v.as_of else l.now()
                if v.cmd=='preview':
                    d=candidate(instance,v.csv,v.expect_key_id,cut,v.days); out={'preview_sha256':a.sha(a.canonical(d)),'content':d}
                else: out=publish(instance,v.csv,v.expect_key_id,cut,v.days,v.expect_preview_sha256,v.reviewer,v.reason,v.approve_public,v.replace_version)
        print(json.dumps(out,ensure_ascii=False,indent=2,allow_nan=False))
    except Exception as exc: p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': main()
