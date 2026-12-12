"""Private append-only field evidence, explicit authorization and ML-DSA-65.
No network, scheduler, institutional inference or publication.
"""
import argparse
import json
import os
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from . import attestation as a, field_observation as field

KIND='NATIVE_FIELD_OBSERVATION'
LIMIT=2_000_000
REF=re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{2,79}\Z')


def now(): return datetime.now(timezone.utc)
def iso(d): return d.isoformat()
def time_value(s):
    d=datetime.fromisoformat(s)
    if d.tzinfo is None or d.utcoffset()!=timedelta(0): raise ValueError('Fecha UTC requerida')
    return d

def check_ref(ref):
    if not isinstance(ref,str) or not REF.fullmatch(ref) or ref.upper() in {'REFERENCIA_REAL','PLACEHOLDER','TEST','DEMO','TODO','TBD','EXAMPLE','FIXTURE'}:
        raise ValueError('Referencia real de autorización requerida, no provisional')
    return ref

def text(value):
    if not isinstance(value,str) or not 5<=len(value.strip())<=1000: raise ValueError('Justificación explícita requerida (5–1000 caracteres)')
    return value.strip()

def ref_file(ref): return a.sha(check_ref(ref).encode())+'.json'

def read_json(path,limit=LIMIT): return a.parse(a.private_read(path,limit))

def paths(root):
    return tuple(a.private_dir(root/x) for x in ('authorizations','revocations','records'))

def validate_auth(obj):
    if not isinstance(obj,dict) or set(obj)!={'schema','reference','hostname','registered_at','expires_at','operator','basis','scope'} or obj['schema']!=1 or obj['scope']!='SINGLE_TLS_SESSION_I314_OWN_ENDPOINT': raise ValueError('Autorización inválida')
    check_ref(obj['reference']); field.authorize(obj['hostname'],True,obj['reference']); text(obj['operator']);text(obj['basis'])
    start,end=time_value(obj['registered_at']),time_value(obj['expires_at'])
    if not start<end<=start+timedelta(days=30): raise ValueError('Vigencia inválida')
    return start,end

def register(root,host,ref,operator,basis,hours):
    check_ref(ref);field.authorize(host,True,ref)
    if type(hours) is not int or not 1<=hours<=720: raise ValueError('Vigencia de 1 a 720 horas')
    start=now(); obj={'schema':1,'reference':ref,'hostname':host,'registered_at':iso(start),'expires_at':iso(start+timedelta(hours=hours)),'operator':text(operator),'basis':text(basis),'scope':'SINGLE_TLS_SESSION_I314_OWN_ENDPOINT'}
    validate_auth(obj)
    with a.locked(root) as root:
        auth,_,_=paths(root);a.write_atomic(auth/ref_file(ref),a.canonical(obj))
    return obj

def revoke(root,ref,reason):
    with a.locked(root) as root:
        auth,rev,_=paths(root);obj=read_json(auth/ref_file(ref));validate_auth(obj)
        if obj['reference']!=ref: raise ValueError('Referencia no coincide')
        a.write_atomic(rev/ref_file(ref),a.canonical({'reference':ref,'revoked_at':iso(now()),'reason':text(reason)}))

def observe_registered(root,ref,out):
    with a.locked(root) as root:
        auth,rev,_=paths(root)
        if (rev/ref_file(ref)).exists(): raise ValueError('Autorización revocada')
        obj=read_json(auth/ref_file(ref));start,end=validate_auth(obj)
        if obj['reference']!=ref or not start<=now()<end: raise ValueError('Autorización fuera de vigencia')
        return field.save_observation(out,obj['hostname'],True,ref)


def validate_artifact(obj):
    if not isinstance(obj,dict) or set(obj)!={'schema','authorization','review','report_b64','report_file_sha256','limitation'} or obj['schema']!=1 or obj['limitation']!='PRIVATE_PILOT_NO_INSTITUTIONAL_ATTRIBUTION_NO_PUBLICATION': raise ValueError('Artefacto inválido')
    raw=a.unb64(obj['report_b64'])
    if len(raw)>LIMIT or a.sha(raw)!=obj['report_file_sha256']: raise ValueError('Archivo original alterado')
    report=a.parse(raw)
    if not field.verify_report(report): raise ValueError('Informe inválido o alterado')
    auth=obj['authorization']; start,end=validate_auth(auth)
    if report['authorization_ref']!=auth['reference'] or report['hostname']!=auth['hostname']: raise ValueError('Informe fuera del alcance')
    began,finished=time_value(report['started_at']),time_value(report['finished_at'])
    review=obj['review']
    if not isinstance(review,dict) or set(review)!={'reviewer','reason','reviewed_at','decision'} or review['decision']!='ACCEPTED_PRIVATE_PILOT': raise ValueError('Revisión inválida')
    text(review['reviewer']);text(review['reason']); reviewed=time_value(review['reviewed_at'])
    if not start<=began<=finished<=end or not finished<=reviewed: raise ValueError('Medición fuera de vigencia o revisión anterior a medición')
    if report['verified_handshake'] is True and (report['failure'] is not None or report['returncode']!=0): raise ValueError('Estado contradictorio')
    return report

def verify(raw,public,expected):
    if not a.HEX.fullmatch(expected) or a.key_id(public)!=expected: raise ValueError('Huella de confianza incorrecta')
    manifest=a.verify_bundle(raw,public)
    if manifest['kind']!=KIND: raise ValueError('Tipo de paquete incorrecto')
    obj=a.parse(a.unb64(a.parse(raw)['artifact_b64']))
    r=validate_artifact(obj)
    if time_value(manifest['created_at'])<time_value(obj['review']['reviewed_at']):
        # core.utc() uses second precision; permit truncation within the same second.
        if time_value(obj['review']['reviewed_at'])-time_value(manifest['created_at'])>=timedelta(seconds=1): raise ValueError('Fecha de firma anterior a revisión')
    return {'signature':'VALID','key_id':expected,'report_sha256':r['report_sha256'],'hostname':r['hostname'],'observed_at':r['finished_at'],'verified_handshake':r['verified_handshake'],'key_exchange':r['key_exchange'],'authentication':r['authentication'],'attribution':'UNDETERMINED','publication_eligible':False,'timestamp_trusted':False}

def local_verify(raw,keyroot):
    k=a.parse(raw)['manifest']['key_id']; s=a.state(keyroot)
    if not a.HEX.fullmatch(k) or k not in s['keys']: raise ValueError('Clave no registrada')
    pub=a.private_read(a.private_dir(a.private_dir(keyroot/'keys',False)/k,False)/'public.pem',100_000)
    result=verify(raw,pub,k);result['local_key_status']=s['keys'][k]['status'];return result

def sign(root,keyroot,report_path,reviewer,reason):
    raw=a.private_read(report_path,LIMIT);r=a.parse(raw)
    if not field.verify_report(r): raise ValueError('Informe inválido o alterado')
    ref=check_ref(r['authorization_ref'])
    with a.locked(root) as root:
        auth,rev,records=paths(root)
        if (rev/ref_file(ref)).exists(): raise ValueError('Autorización revocada')
        approval=read_json(auth/ref_file(ref)); validate_auth(approval)
        obj={'schema':1,'authorization':approval,'review':{'reviewer':text(reviewer),'reason':text(reason),'reviewed_at':iso(now()),'decision':'ACCEPTED_PRIVATE_PILOT'},'report_b64':a.b64(raw),'report_file_sha256':a.sha(raw),'limitation':'PRIVATE_PILOT_NO_INSTITUTIONAL_ATTRIBUTION_NO_PUBLICATION'}
        validate_artifact(obj)
        dest=records/(r['report_sha256']+'.json')
        if dest.exists() or dest.is_symlink(): raise FileExistsError('Medición ya registrada; no se sobrescribe')
        with a.locked(keyroot) as keyroot:
            s=a.state(keyroot);k=s['active']
            if not k: raise ValueError('Sin clave activa; ejecutar attestation init-key')
            d=a.private_dir(a.private_dir(keyroot/'keys',False)/k,False)
            private=a.private_read(d/'private.pem',100_000);public=a.private_read(d/'public.pem',100_000)
            if a.key_id(public)!=k: raise ValueError('Clave activa alterada')
            bundle=a.make_bundle(private,public,KIND,obj)
            verify(bundle,public,k);a.write_atomic(dest,bundle)
        return dest

def overview(root):
    root=Path(root)
    counts={'authorizations':0,'revocations':0,'records':0,'llm_calls':0,'publication_enabled':False}
    if root.exists():
        a.private_dir(root,False)
        for folder in ('authorizations','revocations','records'):
            p=root/folder
            if p.exists(): counts[folder]=sum(1 for x in a.private_dir(p,False).glob('*.json') if a.HEX.fullmatch(x.stem) and x.is_file() and not x.is_symlink())
    return counts

def history(root,keyroot,*,include_algorithms=False):
    folder=a.private_dir(root/'records',False) if (root/'records').exists() else None
    if folder is None: return []
    rows=[]
    for p in sorted(folder.glob('*.json')):
        if not a.HEX.fullmatch(p.stem): continue
        try:
            raw=a.private_read(p,a.MAX_BUNDLE)
            r=local_verify(raw,keyroot)
            if r['report_sha256']!=p.stem: raise ValueError('Nombre no coincide con informe')
            artifact=a.parse(a.unb64(a.parse(raw)['artifact_b64']))
            if include_algorithms:
                report=a.parse(a.unb64(artifact['report_b64']))
                r.update({k:report[k] for k in ('protocol','group','handshake_signature_scheme','cipher','client_groups')})
            r['local_authorization_revoked']=(root/'revocations'/ref_file(artifact['authorization']['reference'])).exists()
            from . import evidence_revocation as rev
            r['local_evidence_revoked']=rev.excluded(root.parent,'native',p.stem)
            rows.append(r)
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError) as e: rows.append({'report_sha256':p.stem,'signature':'UNVERIFIED','error':str(e)})
    return sorted(rows,key=lambda x:(x.get('observed_at',''),x['report_sha256']),reverse=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('status','history'):sub.add_parser(cmd)
    q=sub.add_parser('authorize');q.add_argument('--host',choices=field.TARGETS,required=True);q.add_argument('--ref',required=True);q.add_argument('--operator',required=True);q.add_argument('--basis',required=True);q.add_argument('--hours',type=int,default=24);q.add_argument('--confirm-authorized',action='store_true')
    q=sub.add_parser('observe');q.add_argument('--ref',required=True);q.add_argument('--out',required=True)
    q=sub.add_parser('revoke');q.add_argument('--ref',required=True);q.add_argument('--reason',required=True)
    q=sub.add_parser('sign');q.add_argument('report');q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True);q.add_argument('--approve-private',action='store_true')
    q=sub.add_parser('verify');q.add_argument('bundle');q.add_argument('--public-key',required=True);q.add_argument('--expect-key-id',required=True)
    v=p.parse_args()
    try:
        if v.cmd=='verify': result=verify(a.read_limited(v.bundle,a.MAX_BUNDLE),a.read_limited(v.public_key,100_000),v.expect_key_id)
        else:
            if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
            instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'));instance.mkdir(mode=0o700,parents=True,exist_ok=True)
            root=instance/'native-ledger';keyroot=instance/'attestation'
            if v.cmd=='status':result=overview(root)
            elif v.cmd=='history':result=history(root,keyroot)
            elif v.cmd=='authorize':
                if not v.confirm_authorized:raise ValueError('Confirmación explícita requerida')
                result=register(root,v.host,v.ref,v.operator,v.basis,v.hours)
            elif v.cmd=='observe':
                r=observe_registered(root,v.ref,Path(v.out));result={k:r[k] for k in ('hostname','verified_handshake','key_exchange','authentication','report_sha256')}
            elif v.cmd=='revoke':revoke(root,v.ref,v.reason);result={'revoked':True}
            else:
                if not v.approve_private:raise ValueError('Aprobación privada explícita requerida')
                result={'bundle':str(sign(root,keyroot,Path(v.report),v.reviewer,v.reason)),'publication_eligible':False}
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception as e:p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
