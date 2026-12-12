"""Offline intake of operator/owner supplied TLS observations. Never contacts a host."""
import argparse
import json
import os
from pathlib import Path
from datetime import timedelta
from . import attestation as a, campaign as c, native_ledger as l, native_observation as n

KIND='CAMPAIGN_OBSERVATION_IMPORT'
SCHEMA='qmonitor-campaign-observation-v1'
LIMIT=200_000


def digest(value):
    if not isinstance(value,str) or not a.HEX.fullmatch(value):raise ValueError('SHA-256 inválido')
    return value


def check_review(plan, cat):
    if not isinstance(plan,dict):raise ValueError('Revisión inválida')
    created=l.time_value(plan['created_at'])
    inputs={'schema':c.SCHEMA,'catalogue_sha256':plan['catalogue_sha256'],'reviewer':plan['reviewer'],'items':plan['items']}
    if c.prepare(cat,inputs,created)!=plan:raise ValueError('Revisión no conforme o catálogo modificado')
    return created


def load_review(instance,cat,ref):
    folder=a.private_dir(instance/'campaign-review',False)
    raw=a.private_read(folder/(digest(ref)+'.json'),LIMIT)
    if a.sha(raw)!=ref:raise ValueError('Revisión alterada')
    plan=a.parse(raw);check_review(plan,cat);return plan


def validate(cat,obj):
    if not isinstance(obj,dict) or set(obj)!={'schema','review_sha256','review','observation','accepted_at','reviewer','reason','limitation'} or obj['schema']!=1 or obj['limitation']!='IMPORTED_OPERATOR_ASSERTION_NOT_NATIVE_CAPTURE_NOT_PUBLICATION':raise ValueError('Artefacto inválido')
    plan=obj['review'];created=check_review(plan,cat)
    if a.sha(a.canonical(plan))!=digest(obj['review_sha256']):raise ValueError('Revisión no coincide')
    r=obj['observation']
    if not isinstance(r,dict) or set(r)!={'schema','hostname','authorization_ref','source_reference','source_kind','started_at','finished_at','client_profile','returncode','transcript_b64'} or r['schema']!=SCHEMA:raise ValueError('Formato de observación inválido')
    if r['source_kind'] not in ('OWNER_SUPPLIED','AUTHORIZED_OPERATOR_SUPPLIED') or r['client_profile']!='TLS1.3 X25519MLKEM768:X25519':raise ValueError('Procedencia o perfil no admitido')
    l.text(r['source_reference']);l.text(obj['reviewer']);l.text(obj['reason']);l.check_ref(r['authorization_ref'])
    items=[i for i in plan['items'] if i['domain']==r['hostname'] and i['reference']==r['authorization_ref']]
    if len(items)!=1:raise ValueError('Observación fuera de revisión')
    i=items[0];start=l.time_value(r['started_at']);end=l.time_value(r['finished_at']);accepted=l.time_value(obj['accepted_at'])
    if not max(created,l.time_value(i['valid_from']))<=start<=end<=min(accepted,l.time_value(i['valid_until'])) or end-start>timedelta(minutes=5):raise ValueError('Cronología fuera del alcance documentado')
    raw=a.unb64(r['transcript_b64'])
    if not 1<=len(raw)<=65536 or type(r['returncode']) is not int or not 0<=r['returncode']<=255:raise ValueError('Transcripción o código inválido')
    parsed=n.parse_summary(raw,r['returncode'],r['hostname'])
    # Only groups offered by this declared profile are accepted as conclusive.
    if parsed['verified_handshake'] and parsed['group'] not in ('X25519MLKEM768','X25519'):raise ValueError('Grupo fuera del perfil declarado')
    return {'hostname':r['hostname'],'observed_at':r['finished_at'],'source_kind':r['source_kind'],'transcript_sha256':a.sha(raw),'review_sha256':obj['review_sha256'],'catalogue_sha256':cat['source_sha256'],**parsed,'attribution':'UNDETERMINED','origin_protection':'UNKNOWN','timestamp_trusted':False,'native_capture_verified':False,'publication_eligible':False}


def record_id(result):return a.sha(a.canonical([result['review_sha256'],result['hostname']]))


def verify(cat,raw,public,expected):
    if a.key_id(public)!=digest(expected):raise ValueError('Clave de confianza incorrecta')
    m=a.verify_bundle(raw,public)
    if m['kind']!=KIND:raise ValueError('Tipo de firma incorrecto')
    obj=a.parse(a.unb64(a.parse(raw)['artifact_b64']));r=validate(cat,obj)
    if l.time_value(obj['accepted_at'])-l.time_value(m['created_at'])>=timedelta(seconds=1):raise ValueError('Firma anterior a revisión')
    return {**r,'signature':'VALID','key_id':expected,'record_id':record_id(r)}


def accept(instance,cat,review_hash,observation,reviewer,reason,confirmed=False):
    if not confirmed:raise ValueError('Aprobación privada explícita requerida')
    plan=load_review(instance,cat,review_hash)
    obj={'schema':1,'review_sha256':review_hash,'review':plan,'observation':observation,'reviewer':l.text(reviewer),'reason':l.text(reason),'accepted_at':l.iso(l.now()),'limitation':'IMPORTED_OPERATOR_ASSERTION_NOT_NATIVE_CAPTURE_NOT_PUBLICATION'}
    r=validate(cat,obj);keyroot=instance/'attestation'
    with a.locked(instance/'campaign-evidence') as store:
        records=a.private_dir(store/'records');dest=records/(record_id(r)+'.json')
        if dest.exists() or dest.is_symlink():raise FileExistsError('Ya existe observación para este dominio y revisión')
        with a.locked(keyroot) as kr:
            k=a.state(kr)['active']
            if not k:raise ValueError('Sin clave activa')
            keydir=a.private_dir(a.private_dir(kr/'keys',False)/k,False)
            pub=a.private_read(keydir/'public.pem',100_000);priv=a.private_read(keydir/'private.pem',100_000)
            bundle=a.make_bundle(priv,pub,KIND,obj);result=verify(cat,bundle,pub,k)
            a.write_atomic(dest,bundle)
    return result


def history(instance,cat):
    store=instance/'campaign-evidence';rows=[]
    if not store.exists():return rows
    a.private_dir(store,False);records=a.private_dir(store/'records',False);kr=instance/'attestation'
    for p in sorted(records.glob('*.json')):
        try:
            raw=a.private_read(p,1_000_000);k=digest(a.parse(raw)['manifest']['key_id']);state=a.state(kr)
            keydir=a.private_dir(a.private_dir(kr/'keys',False)/k,False);pub=a.private_read(keydir/'public.pem',100_000)
            r=verify(cat,raw,pub,k)
            if p.stem!=r['record_id']:raise ValueError('Nombre no coincide')
            # The original documentary review must still be present and intact.
            load_review(instance,cat,r['review_sha256'])
            from . import evidence_revocation as rev
            rows.append({**r,'local_key_status':state['keys'][k]['status'],'local_evidence_revoked':rev.excluded(instance,'imported',p.stem)})
        except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):rows.append({'record_id':p.stem,'signature':'UNVERIFIED'})
    return rows


def status(instance,cat):
    rows=history(instance,cat);eligible=[r for r in rows if r['signature']=='VALID' and not r.get('local_evidence_revoked') and r['local_key_status'] in ('ACTIVE','RETIRED')];hosts={r['hostname'] for r in eligible if r['verified_handshake'] and 'INDETERMINATE' not in (r['key_exchange'],r['authentication'])}
    return {'catalogue_sha256':cat['source_sha256'],'records':len(rows),'valid_nonrevoked_records':len(eligible),'excluded_records':len(rows)-len(eligible),'domains_with_conclusive_imported_history':len(hosts),'indeterminate_records':sum(not r['verified_handshake'] or 'INDETERMINATE' in (r['key_exchange'],r['authentication']) for r in eligible),'native_capture_verified':False,'network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}


def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('status','history','accept','verify'):
        q=s.add_parser(cmd);q.add_argument('--csv',default='examples/institutions.csv')
        if cmd=='accept':
            q.add_argument('--review-sha256',required=True);q.add_argument('--observation',required=True);q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True);q.add_argument('--approve-private',action='store_true')
        if cmd=='verify':q.add_argument('bundle');q.add_argument('--public-key',required=True);q.add_argument('--expect-key-id',required=True)
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        cat=c.catalogue(a.read_limited(v.csv,c.MAX_CSV))
        if v.cmd=='status':r=status(instance,cat)
        elif v.cmd=='history':r=history(instance,cat)
        elif v.cmd=='verify':r=verify(cat,a.private_read(v.bundle,1_000_000),a.read_limited(v.public_key,100_000),v.expect_key_id)
        else:r=accept(instance,cat,v.review_sha256,a.parse(a.private_read(v.observation,LIMIT)),v.reviewer,v.reason,v.approve_private)
        print(json.dumps(r,ensure_ascii=False,indent=2))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as e:p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
