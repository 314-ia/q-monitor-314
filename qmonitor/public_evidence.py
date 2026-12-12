"""Explicit, offline publication of one signed I-314 pilot summary. No network.
The public object is a separate attestation, never a copy of the private bundle.
"""
import argparse
import json
import os
import re
import stat
from pathlib import Path
from . import attestation as a
from . import native_ledger as ledger

SCHEMA = 'Q-MONITOR-314/public-native-evidence/1'
PIN_ENV = 'QMONITOR_PUBLIC_EVIDENCE_KEY_ID'
MAX_BYTES = 32_000
HOSTS = ('i-314.com', 'qlab.i-314.com')
GROUPS = {'X25519MLKEM768':'HYBRID_PQC_OBSERVED', 'X25519':'CLASSICAL_OBSERVED'}
CIPHERS = {'TLS_AES_256_GCM_SHA384','TLS_AES_128_GCM_SHA256','TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_CCM_SHA256','TLS_AES_128_CCM_8_SHA256'}
SIGNATURES = {**{s:'CLASSICAL_OBSERVED' for s in ('ecdsa_secp256r1_sha256','ecdsa_secp384r1_sha384','ecdsa_secp521r1_sha512','rsa_pss_rsae_sha256','rsa_pss_rsae_sha384','rsa_pss_rsae_sha512','rsa_pss_pss_sha256','rsa_pss_pss_sha384','rsa_pss_pss_sha512','ed25519','ed448')}, **{s:'ML_DSA_OBSERVED' for s in ('mldsa44','mldsa65','mldsa87','ml-dsa-44','ml-dsa-65','ml-dsa-87')}}
FIELDS = {'schema','algorithm','canonicalization','key_id','report_sha256','hostname','observed_at','published_at','protocol','cipher','group','handshake_signature_scheme','key_exchange','authentication','verified_handshake','scope','attribution','origin_protection','catalogue_included','timestamp_trusted','source_signature_verified_at_publication','publication_approved'}


def instance_path():
    return Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))


def release_path(instance=None):
    return (instance if instance is not None else instance_path())/'public'/'native-evidence.json'


def check_pin(pin):
    if not isinstance(pin,str) or not a.HEX.fullmatch(pin):
        raise ValueError('Se requiere huella SPKI ML-DSA-65 de confianza, obtenida por canal independiente')
    return pin


def validate_summary(s):
    if type(s) is not dict or set(s)!=FIELDS: raise ValueError('Campos públicos inválidos')
    if s['schema']!=SCHEMA or s['algorithm']!=a.ALGORITHM or s['canonicalization']!=a.CANON: raise ValueError('Perfil de publicación inválido')
    check_pin(s['key_id']);check_pin(s['report_sha256'])
    if s['hostname'] not in HOSTS or s['scope']!='OWN_PUBLIC_TLS_ENDPOINT_PILOT' or s['attribution']!='UNDETERMINED' or s['origin_protection']!='UNKNOWN': raise ValueError('Alcance no publicable')
    for key,val in [('verified_handshake',True),('catalogue_included',False),('timestamp_trusted',False),('source_signature_verified_at_publication',True),('publication_approved',True)]:
        if s[key] is not val: raise ValueError('Estado público inválido')
    if s['protocol']!='TLSv1.3' or s['cipher'] not in CIPHERS or s['group'] not in GROUPS or s['key_exchange']!=GROUPS[s['group']] or s['handshake_signature_scheme'] not in SIGNATURES or s['authentication']!=SIGNATURES[s['handshake_signature_scheme']]: raise ValueError('Perfil criptográfico no reconocido o inconsistente')
    if ledger.time_value(s['observed_at'])>ledger.time_value(s['published_at']): raise ValueError('Cronología inválida')
    return s


def verify(raw,expected):
    check_pin(expected)
    if len(raw)>MAX_BYTES: raise ValueError('Publicación demasiado grande')
    e=a.parse(raw)
    if type(e) is not dict or set(e)!={'summary','public_key_b64','signature_b64'}: raise ValueError('Formato público inválido')
    s=validate_summary(e['summary']); public=a.unb64(e['public_key_b64'])
    # Only allow a single canonical public PEM, not appended content or private data.
    if len(public)>4096 or public!=a.run('pkey','-pubin','-pubout',data=public): raise ValueError('PEM público inválido')
    if s['key_id']!=expected or a.key_id(public)!=expected: raise ValueError('Huella de confianza no coincide')
    a.verify_bytes(public,a.canonical(s),a.unb64(e['signature_b64']))
    return e


def read_public(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('Publicación no regular')
        raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Publicación demasiado grande')
    return raw


def load(path,expected):
    return verify(read_public(path),expected)


def source_summary(root,keyroot,report_id):
    check_pin(report_id)
    from . import evidence_revocation as rev
    if rev.excluded(root.parent,'native',report_id):raise ValueError('Evidencia excluida localmente')
    raw=a.private_read(a.private_dir(root/'records',False)/(report_id+'.json'),a.MAX_BUNDLE)
    v=ledger.local_verify(raw,keyroot)
    if v['report_sha256']!=report_id or v['local_key_status'] not in ('ACTIVE','RETIRED') or not v['verified_handshake']: raise ValueError('Evidencia no elegible')
    obj=a.parse(a.unb64(a.parse(raw)['artifact_b64']))
    r=ledger.validate_artifact(obj)
    ref=obj['authorization']['reference']
    if (root/'revocations'/ledger.ref_file(ref)).exists(): raise ValueError('Autorización revocada')
    # Require unchanged local authorization, not just the signed copy.
    if ledger.read_json(a.private_dir(root/'authorizations',False)/ledger.ref_file(ref))!=obj['authorization']: raise ValueError('Autorización local alterada')
    return r


def publish(instance,report_id,expected,reviewer,reason,approved=False):
    if not approved: raise ValueError('Aprobación pública explícita requerida')
    check_pin(expected);reviewer=ledger.text(reviewer);reason=ledger.text(reason)
    root=instance/'native-ledger';keyroot=instance/'attestation'
    with a.locked(root), a.locked(keyroot):
        r=source_summary(root,keyroot,report_id)
        if a.state(keyroot)['active']!=expected: raise ValueError('La clave activa no coincide con la huella aprobada')
        folder=a.private_dir(a.private_dir(keyroot/'keys',False)/expected,False)
        private=a.private_read(folder/'private.pem',100_000);public=a.private_read(folder/'public.pem',100_000)
        s={k:r[k] for k in ('hostname','protocol','cipher','group','handshake_signature_scheme','key_exchange','authentication','verified_handshake','report_sha256')}
        s.update(schema=SCHEMA,algorithm=a.ALGORITHM,canonicalization=a.CANON,key_id=expected,observed_at=r['finished_at'],published_at=ledger.iso(ledger.now()),scope='OWN_PUBLIC_TLS_ENDPOINT_PILOT',attribution='UNDETERMINED',origin_protection='UNKNOWN',catalogue_included=False,timestamp_trusted=False,source_signature_verified_at_publication=True,publication_approved=True)
        validate_summary(s)
        dest=release_path(instance); dest.parent.mkdir(mode=0o700,exist_ok=True)
        if dest.parent.is_symlink() or not dest.parent.is_dir(): raise ValueError('Directorio público inválido')
        if dest.exists() or dest.is_symlink(): raise FileExistsError('Ya existe publicación; no se reemplaza')
        e={'summary':s,'public_key_b64':a.b64(public),'signature_b64':a.b64(a.sign_bytes(private,a.canonical(s)))}
        raw=a.canonical(e);verify(raw,expected)
        audit=a.private_dir(root/'public-approvals')
        # Intent logged before the public write; intent does not itself establish publication.
        intent={'reviewer':reviewer,'reason':reason,'report_sha256':report_id,'release_sha256':a.sha(raw),'approved_at':s['published_at'],'decision':'APPROVED_PUBLIC_PILOT_SUMMARY'}
        a.write_atomic(audit/(a.sha(raw)+'.json'),a.canonical(intent))
        a.write_atomic(dest,raw)
    return s


def withdraw(instance,expected,report_id,confirmed=False):
    if not confirmed: raise ValueError('Confirmación de retiro requerida')
    check_pin(report_id)
    with a.locked(instance/'native-ledger'):
        path=release_path(instance);e=load(path,expected)
        if e['summary']['report_sha256']!=report_id: raise ValueError('Informe no coincide')
        path.unlink()
    return {'withdrawn':True,'report_sha256':report_id}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('publish');q.add_argument('--report-sha256',required=True);q.add_argument('--expect-key-id',required=True);q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True);q.add_argument('--approve-public',action='store_true')
    q=sub.add_parser('verify');q.add_argument('file');q.add_argument('--expect-key-id',required=True)
    q=sub.add_parser('withdraw');q.add_argument('--report-sha256',required=True);q.add_argument('--expect-key-id',required=True);q.add_argument('--confirm-withdraw',action='store_true')
    v=p.parse_args()
    try:
        if v.cmd=='verify': result={'signature':'VALID','summary':load(Path(v.file),v.expect_key_id)['summary']}
        else:
            if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo operación administrativa research')
            if v.cmd=='publish': result=publish(instance_path(),v.report_sha256,v.expect_key_id,v.reviewer,v.reason,v.approve_public)
            else: result=withdraw(instance_path(),v.expect_key_id,v.report_sha256,v.confirm_withdraw)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception as e: p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__': main()
