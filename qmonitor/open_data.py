"""Versioned, explicitly approved public catalogue aggregates. Offline signing only."""
import argparse
import csv
import io
import json
import os
import stat
from pathlib import Path
from . import attestation as a, publication as p, public_evidence as pe, native_ledger as l

SCHEMA='Q-MONITOR-314/open-data/1'
PIN_ENV='QMONITOR_OPEN_DATA_KEY_ID'
MAX_BYTES=1_100_000
CSV_HEADER=('country','region','sector','institution_count')


def path(instance):
    return Path(instance)/'public'/'open-data.json'


def read(path_,limit=MAX_BYTES):
    fd=os.open(path_,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('Archivo no regular')
        raw=f.read(limit+1)
    if len(raw)>limit: raise ValueError('Archivo demasiado grande')
    return raw


def csv_bytes(catalogue):
    p.validate(catalogue)
    buf=io.StringIO(newline='');w=csv.writer(buf,lineterminator='\n');w.writerow(CSV_HEADER)
    for row in sorted(catalogue['cells'],key=lambda r:(r['country'],r['region'],r['sector'])):
        w.writerow([row['country'],row['region'],row['sector'],row['n']])
    return buf.getvalue().encode('utf-8')


def validate(dataset):
    fields={'schema','algorithm','canonicalization','key_id','released_at','scope','catalogue','csv_sha256','publication_approved','timestamp_trusted','pqc_measurement_statistics'}
    if type(dataset)!=dict or set(dataset)!=fields: raise ValueError('Campos de dataset inválidos')
    if dataset['schema']!=SCHEMA or dataset['algorithm']!=a.ALGORITHM or dataset['canonicalization']!=a.CANON: raise ValueError('Perfil inválido')
    pe.check_pin(dataset['key_id']);pe.check_pin(dataset['csv_sha256'])
    if dataset['scope']!='CATALOGUE_AGGREGATES_ONLY' or dataset['publication_approved'] is not True or dataset['timestamp_trusted'] is not False or dataset['pqc_measurement_statistics'] is not None: raise ValueError('Alcance inválido')
    cat=p.validate(dataset['catalogue'])
    if l.time_value(cat['published_at'])>l.time_value(dataset['released_at']): raise ValueError('Cronología inválida')
    if a.sha(csv_bytes(cat))!=dataset['csv_sha256']: raise ValueError('Hash CSV incorrecto')
    return dataset


def verify(raw,pin):
    pe.check_pin(pin)
    if len(raw)>MAX_BYTES: raise ValueError('Dataset demasiado grande')
    e=a.parse(raw)
    if type(e)!=dict or set(e)!={'dataset','version_id','public_key_b64','signature_b64'}: raise ValueError('Formato inválido')
    d=validate(e['dataset']);v=pe.check_pin(e['version_id']);pub=a.unb64(e['public_key_b64'])
    if v!=a.sha(a.canonical(d)): raise ValueError('Identificador de versión incorrecto')
    if len(pub)>4096 or pub!=a.run('pkey','-pubin','-pubout',data=pub): raise ValueError('PEM inválido')
    if d['key_id']!=pin or a.key_id(pub)!=pin: raise ValueError('Huella de confianza incorrecta')
    a.verify_bytes(pub,a.canonical(d),a.unb64(e['signature_b64']))
    return e


def load(path_,pin): return verify(read(path_),pin)


def preview(source):
    cat=p.validate(a.parse(read(source,p.MAX_BYTES)))
    return {'catalogue_digest':cat['digest'],'institutions':cat['enabled'],'unique_domains':cat['unique_domains'],'cells':len(cat['cells']),'csv_sha256':a.sha(csv_bytes(cat)),'pqc_measurement_statistics':None}


def publish(instance,source,expected_digest,pin,reviewer,reason,approved=False,previous=None):
    if not approved: raise ValueError('Aprobación explícita requerida')
    pe.check_pin(expected_digest);pe.check_pin(pin);reviewer=l.text(reviewer);reason=l.text(reason)
    if previous is not None: pe.check_pin(previous)
    instance=Path(instance);root=instance/'open-data';keys=instance/'attestation'
    # Source is the already-public aggregate, never the private catalogue or DB.
    cat=p.validate(a.parse(read(source,p.MAX_BYTES)))
    if cat['digest']!=expected_digest: raise ValueError('Digest del catálogo distinto al aprobado')
    with a.locked(root),a.locked(keys):
        dest=path(instance)
        dest.parent.mkdir(mode=0o700,exist_ok=True)
        if dest.parent.is_symlink() or not dest.parent.is_dir(): raise ValueError('Directorio público inválido')
        if dest.exists() or dest.is_symlink():
            if previous is None or load(dest,pin)['version_id']!=previous: raise ValueError('Indicar versión anterior exacta para reemplazar')
        elif previous is not None: raise ValueError('No hay versión anterior activa')
        if a.state(keys)['active']!=pin: raise ValueError('Clave activa distinta a la aprobada')
        folder=a.private_dir(a.private_dir(keys/'keys',False)/pin,False)
        private=a.private_read(folder/'private.pem',100_000);pub=a.private_read(folder/'public.pem',100_000)
        d={'schema':SCHEMA,'algorithm':a.ALGORITHM,'canonicalization':a.CANON,'key_id':pin,'released_at':l.iso(l.now()),'scope':'CATALOGUE_AGGREGATES_ONLY','catalogue':cat,'csv_sha256':a.sha(csv_bytes(cat)),'publication_approved':True,'timestamp_trusted':False,'pqc_measurement_statistics':None}
        v=a.sha(a.canonical(d));e={'dataset':d,'version_id':v,'public_key_b64':a.b64(pub),'signature_b64':a.b64(a.sign_bytes(private,a.canonical(d)))}
        raw=a.canonical(e);verify(raw,pin)
        versions=a.private_dir(root/'versions');approvals=a.private_dir(root/'approvals')
        a.write_atomic(versions/(v+'.json'),raw)
        a.write_atomic(approvals/(v+'.json'),a.canonical({'version_id':v,'reviewer':reviewer,'reason':reason,'previous':previous,'decision':'APPROVED_PUBLIC_AGGREGATE','catalogue_digest':expected_digest}))
        a.write_atomic(dest,raw,replace=previous is not None)
    return {'version_id':v,'catalogue_digest':expected_digest,'csv_sha256':d['csv_sha256'],'signature':'VALID','publication':'CATALOGUE_AGGREGATES_ONLY'}


def withdraw(instance,pin,version,confirmed=False):
    if not confirmed: raise ValueError('Confirmación explícita requerida')
    pe.check_pin(version)
    with a.locked(Path(instance)/'open-data'):
        dest=path(instance)
        if load(dest,pin)['version_id']!=version: raise ValueError('Versión distinta')
        dest.unlink()
    return {'withdrawn':version}


def indicators(e,c='',s='',region=''):
    cat=e['dataset']['catalogue'];m=p.coverage(cat,c,s,region)
    return {'schema':'Q-MONITOR-314/coverage-response/1','version_id':e['version_id'],'scope':'CATALOGUE_AGGREGATES_ONLY','filters':{'country':c or None,'sector':s or None,'region':region or None},'catalogued_institutions':m['n'],'global_unique_domains':cat['unique_domains'] if not any((c,s,region)) else None,'pqc_key_exchange_pct':None,'pqc_authentication_pct':None,'measurement_coverage_pct':None,'pqc_statistics_status':'NOT_INCLUDED_IN_RELEASE','response_signed':False,'source_dataset_signed':True}


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='cmd',required=True)
    sub.add_parser('preview')
    q=sub.add_parser('publish');q.add_argument('--expect-catalogue-digest',required=True);q.add_argument('--expect-key-id',required=True);q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True);q.add_argument('--approve-public',action='store_true');q.add_argument('--replace-version')
    q=sub.add_parser('verify');q.add_argument('file');q.add_argument('--expect-key-id',required=True);q.add_argument('--csv')
    q=sub.add_parser('withdraw');q.add_argument('--expect-key-id',required=True);q.add_argument('--version',required=True);q.add_argument('--confirm-withdraw',action='store_true')
    x=parser.parse_args();instance=pe.instance_path()
    try:
        if x.cmd=='verify':
            e=load(Path(x.file),x.expect_key_id)
            if x.csv and a.sha(read(Path(x.csv)))!=e['dataset']['csv_sha256']: raise ValueError('CSV no coincide')
            out={'signature':'VALID','version_id':e['version_id'],'csv_sha256':e['dataset']['csv_sha256'],'csv_verified':bool(x.csv),'timestamp_trusted':False}
        else:
            if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo modo administrativo research')
            if x.cmd=='preview': out=preview(p.release_path())
            elif x.cmd=='publish': out=publish(instance,p.release_path(),x.expect_catalogue_digest,x.expect_key_id,x.reviewer,x.reason,x.approve_public,x.replace_version)
            else: out=withdraw(instance,x.expect_key_id,x.version,x.confirm_withdraw)
        print(json.dumps(out,ensure_ascii=False,indent=2))
    except Exception as exc: parser.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': main()
