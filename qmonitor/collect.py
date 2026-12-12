"""Bounded passive acquisition. No target networking; optional crt.sh only.
Source approvals are administrative attestations, not legal determinations.
"""
import argparse, base64, csv, hashlib, io, json, os, re, ssl, time
from datetime import date
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, HTTPSHandler, Request
from . import core

MAX_FILE = 4_000_000
ROOT = Path(__file__).resolve().parent.parent
KINDS = {'ct_crtsh':'CT_ONLINE', 'ct_file':'CT_FILE', 'tls_dataset':'TLS_FILE', 'document_file':'DOCUMENT_FILE', 'provider_file':'PROVIDER_FILE'}
GROUPS = {'MLKEM512':'ML-KEM-512','MLKEM768':'ML-KEM-768','MLKEM1024':'ML-KEM-1024'}
PQC_GROUPS = {k for k,v in core.ALGORITHMS.items() if v in ('HYBRID','PQC_KEM')}
SIG_OIDS = {'2.16.840.1.101.3.4.3.17':'ML-DSA-44','2.16.840.1.101.3.4.3.18':'ML-DSA-65','2.16.840.1.101.3.4.3.19':'ML-DSA-87', '1.2.840.113549.1.1.11':'RSA','1.2.840.113549.1.1.12':'RSA','1.2.840.113549.1.1.13':'RSA','1.2.840.113549.1.1.10':'RSA-PSS','1.2.840.10045.4.3.2':'ECDSA','1.2.840.10045.4.3.3':'ECDSA','1.2.840.10045.4.3.4':'ECDSA','1.3.101.112':'Ed25519'}
for i,(f,n,s) in enumerate(( (f,n,s) for f in ('SHA2','SHAKE') for n in (128,192,256) for s in ('s','f')),20): SIG_OIDS[f'2.16.840.1.101.3.4.3.{i}']=f'SLH-DSA-{f}-{n}{s}'

def init(db):
    db.execute('''CREATE TABLE IF NOT EXISTS collection_runs(id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, source TEXT NOT NULL, institution_id TEXT NOT NULL, status TEXT NOT NULL, input_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL, publication_allowed INTEGER NOT NULL, inserted INTEGER NOT NULL, duplicates INTEGER NOT NULL, detail TEXT NOT NULL)'''); db.commit()

def load_policy(root):
    path=Path(root)/'sources.json'
    if not path.exists(): path=ROOT/'config/sources.example.json'
    obj=json.loads(path.read_text())
    if obj.get('schema')!=1 or not isinstance(obj.get('sources'),dict): raise ValueError('Política de fuentes inválida')
    return obj

def permit(policy,source,country):
    p=policy['sources'].get(source,{})
    if source not in KINDS or p.get('kind')!=KINDS[source] or p.get('enabled') is not True or p.get('collection_allowed') is not True: raise ValueError('Fuente deshabilitada o no autorizada')
    if not isinstance(p.get('countries'),list) or country not in p['countries']: raise ValueError('Jurisdicción no aprobada para esta fuente')
    if any(not isinstance(p.get(k),str) or not p[k].strip() or len(p[k])>400 for k in ('legal_ref','license_ref','approved_by')): raise ValueError('Referencias jurídica, contractual y aprobador obligatorias')
    if date.fromisoformat(p.get('valid_until',''))<core.utc_day(): raise ValueError('Aprobación vencida')
    # Public research project: no ingest into shared metrics from a source lacking aggregate rights.
    if p.get('aggregate_publication_allowed') is not True: raise ValueError('No se acreditaron derechos de publicación agregada; no se importa')
    hosts=p.get('allowed_source_hosts')
    if not isinstance(hosts,list) or not hosts or any(not isinstance(h,str) or not core.valid_domain(h) for h in hosts): raise ValueError('Hosts de fuente aprobados obligatorios')
    if source=='ct_crtsh' and hosts!=['crt.sh']: raise ValueError('CT online limitado a crt.sh')
    return p

def get_inst(db,k):
    r=db.execute('SELECT * FROM institutions WHERE id=? AND enabled=1',(k,)).fetchone()
    if not r or k.startswith('DEMO-') or r['domain'].endswith('.example'): raise ValueError('Institución real habilitada requerida')
    return dict(r)

def read_file(path):
    with open(path,'rb') as f: b=f.read(MAX_FILE+1)
    if len(b)>MAX_FILE: raise ValueError('Archivo supera 4 MB')
    return b

def hash_bytes(b): return hashlib.sha256(b).hexdigest()

def check_ref(ref,p):
    if not isinstance(ref,str) or not core.valid_url(ref) or len(ref)>350: raise ValueError('Referencia HTTPS de fuente requerida (no se consulta)')
    if urlsplit(ref).hostname not in p['allowed_source_hosts']: raise ValueError('Referencia fuera de los hosts de fuente aprobados')
    return ref

def observed(s):
    d=date.fromisoformat(s)
    if d.isoformat()!=s or d>core.utc_day(): raise ValueError('Fecha original ISO inválida')
    return s

def row(inst,p,ref,obs,algorithm,function,claim,excerpt,source_type,scope):
    return dict(zip(core.EV_FIELDS,[inst['id'],inst['domain'],function,algorithm,claim,'UNKNOWN',obs,source_type,ref,excerpt,p['license_ref'],scope]))

def tls_rows(inst,p,raw):
    """Neutral exchange format; upstream record semantics explicitly supplied by operator."""
    data=json.loads(raw)
    if data.get('schema')!=1 or not isinstance(data.get('observations'),list) or len(data['observations'])>1000: raise ValueError('Formato TLS v1 inválido')
    out=[]
    for item in data['observations']:
        if item.get('hostname')!=inst['domain']: raise ValueError('Hostname debe coincidir exactamente con catálogo')
        ref=check_ref(item['source_ref'],p); obs=observed(item['observed_on']); rid=item['record_id']
        if not isinstance(rid,str) or not rid.strip() or len(rid)>160: raise ValueError('ID de observación requerido')
        if item.get('protocol')!='TLS1.3': raise ValueError('Adaptador limitado a TLS 1.3')
        groups=item.get('accepted_groups',[])
        if not isinstance(groups,list) or len(groups)>40 or any(not isinstance(g,str) for g in groups): raise ValueError('Grupos inválidos')
        selected=item.get('selected_group')
        if selected is not None and not isinstance(selected,str): raise ValueError('Grupo negociado inválido')
        for g,claim in [(g,'SUPPORTED') for g in groups]+([(selected,'NEGOTIATED')] if selected else []):
            a=GROUPS.get(g,g)
            if a not in PQC_GROUPS and a not in {'X25519','ECDHE','X25519Kyber768Draft00'}: continue
            # Selected group is positive only if upstream explicitly records a completed handshake.
            if claim=='NEGOTIATED' and item.get('handshake_completed') is not True: continue
            out.append(row(inst,p,ref,obs,a,'KEY_ESTABLISHMENT',claim,f'Registro {rid}; TLS1.3; {claim} {a}; SHA256 archivo {hash_bytes(raw)}','LICENSED_DATASET','Extremo HTTPS público exacto; atribución y origen no verificados'))
        # Optional explicitly observed fields; never infer authentication from a certificate.
        if item.get('handshake_completed') is True:
            auth=item.get('authentication_algorithm')
            if isinstance(auth,str) and (core.ALGORITHMS.get(auth)=='PQC_SIG' or auth in {'RSA-PSS','ECDSA','Ed25519'}):
                out.append(row(inst,p,ref,obs,auth,'AUTHENTICATION','NEGOTIATED',f'Registro {rid}; autenticación explícitamente medida {auth}; SHA256 archivo {hash_bytes(raw)}','LICENSED_DATASET','Extremo HTTPS público exacto; autenticación del handshake según registro de fuente'))
            suite=item.get('cipher_suite')
            suites={'TLS_AES_128_GCM_SHA256':('AES-128-GCM','SHA-256'),'TLS_AES_256_GCM_SHA384':('AES-256-GCM','SHA-384'),'TLS_CHACHA20_POLY1305_SHA256':('ChaCha20-Poly1305','SHA-256')}
            if isinstance(suite,str) and suite in suites:
                for a,f in zip(suites[suite],('SYMMETRIC','HASH')):
                    out.append(row(inst,p,ref,obs,a,f,'CONTEXT',f'Registro {rid}; suite seleccionada {suite}; SHA256 archivo {hash_bytes(raw)}','LICENSED_DATASET','Suite TLS 1.3; no identifica el establecimiento de claves ni la firma'))
    return out

def document_rows(inst,p,raw):
    data=json.loads(raw)
    if data.get('schema')!=1 or not isinstance(data.get('claims'),list) or len(data['claims'])>1000: raise ValueError('Formato documental inválido')
    out=[]
    for item in data['claims']:
        if item.get('institution_id')!=inst['id'] or item.get('domain')!=inst['domain']: raise ValueError('Identidad institucional no coincide')
        claim=item['claim']; src=item['source_type']; ref=check_ref(item['source_ref'],p); obs=observed(item['observed_on'])
        if claim not in ('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION') or src not in ('OFFICIAL_DOCUMENT','VOLUNTARY_SUBMISSION','PUBLIC_RECORD'): raise ValueError('Declaración documental inválida')
        excerpt=item['excerpt']; scope=item['scope']; service=item['service']
        if not all(isinstance(x,str) and x.strip() for x in (excerpt,scope,service)): raise ValueError('Extracto, servicio y alcance obligatorios')
        r=row(inst,p,ref,obs,item['algorithm'],item['function'],claim,excerpt,src,scope);r['service']=service;out.append(r)
    return out

def cert_rows(inst,p,raw,ref,obs):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert=x509.load_pem_x509_certificate(raw) if raw.startswith(b'-----BEGIN CERTIFICATE-----') else x509.load_der_x509_certificate(raw)
    try: names=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound: names=[]
    if inst['domain'] not in [n.lower().rstrip('.') for n in names]: raise ValueError('SAN exacto no encontrado; no se acepta wildcard ni CN como sustituto')
    oid=cert.signature_algorithm_oid.dotted_string; alg=SIG_OIDS.get(oid)
    if alg is None: return []
    fingerprint=hash_bytes(cert.public_bytes(serialization.Encoding.DER))
    return [row(inst,p,check_ref(ref,p),observed(obs),alg,'CERTIFICATE','CERT_ISSUED',f'Firma del emisor OID {oid}; SHA256 DER {fingerprint}; fuente de emisión indicada; no prueba despliegue ni firma del servidor','PUBLIC_CERT_LOG','Certificado con SAN exacto; firma del emisor solamente; no se valida inclusión CT ni cadena')]

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise ValueError('Redirecciones bloqueadas')

def ct_get(params):
    # No target-controlled URL, redirects or environment proxies.
    url='https://crt.sh/?'+urlencode(params)
    opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    req=Request(url,headers={'User-Agent':'Q-MONITOR-314/0.2.0 research (bounded CT lookup)'})
    with opener.open(req,timeout=15) as response:
        b=response.read(MAX_FILE+1)
    if len(b)>MAX_FILE: raise ValueError('Respuesta CT demasiado grande')
    return b

def ct_online(inst,p):
    # One exact domain lookup, up to three certificate downloads, sequential. No target connection.
    raw=ct_get({'q':inst['domain'],'output':'json'}); entries=json.loads(raw)
    if not isinstance(entries,list): raise ValueError('Respuesta CT inválida')
    candidates={}
    for e in entries:
        if inst['domain'] not in str(e.get('name_value','')).lower().splitlines(): continue
        cid=e.get('id'); stamp=str(e.get('entry_timestamp',''))[:10]
        if type(cid) is not int or cid<=0: continue
        try: observed(stamp)
        except (ValueError,TypeError): continue
        candidates[cid]=stamp
    out=[]; hashes=[hash_bytes(raw)]
    for cid,stamp in sorted(candidates.items(),key=lambda x:(x[1],x[0]),reverse=True)[:3]:
        time.sleep(2); b=ct_get({'d':cid}); hashes.append(hash_bytes(b))
        out.extend(cert_rows(inst,p,b,f'https://crt.sh/?id={cid}',stamp))
    return out,core.digest(hashes)

def collect(db,root,source,k,file=None,ref=None,obs=None):
    if source=='provider_file': raise ValueError('Usar python -m qmonitor.provider para atribuciones')
    init(db); inst=get_inst(db,k); policy=load_policy(root); p=permit(policy,source,inst['country']); ph=core.digest(policy)
    # Limit live queries to one approved institution per invocation and once per UTC day per institution.
    if source=='ct_crtsh' and db.execute("SELECT 1 FROM collection_runs WHERE source=? AND institution_id=? AND substr(created_at,1,10)=?",(source,k,core.utc()[:10])).fetchone(): raise ValueError('Consulta CT ya intentada hoy')
    with db:
        run=db.execute('INSERT INTO collection_runs VALUES(NULL,?,?,?,?,?,?,?,?,?,?)',(core.utc(),source,k,'STARTED','',ph,1,0,0,'')).lastrowid
    h=''; n=d=0
    try:
        if source=='ct_crtsh':
            if file or ref or obs: raise ValueError('CT online no acepta URL ni archivo arbitrario')
            rows,h=ct_online(inst,p)
        else:
            if not file: raise ValueError('Archivo local requerido')
            raw=read_file(file); h=hash_bytes(raw)
            rows=tls_rows(inst,p,raw) if source=='tls_dataset' else document_rows(inst,p,raw) if source=='document_file' else cert_rows(inst,p,raw,ref,obs)
        buf=io.StringIO(); w=csv.DictWriter(buf,fieldnames=core.EV_FIELDS); w.writeheader(); w.writerows(rows)
        n,d=core.import_evidence(db,buf.getvalue().encode())
        status='PENDING_REVIEW' if rows else 'NO_RECOGNIZED_EVIDENCE'; detail='Sin aprobación automática; conservar artefacto original autorizado.'
    except Exception as exc:
        with db: db.execute('UPDATE collection_runs SET status=?,input_sha256=?,detail=? WHERE id=?',('FAILED',h,type(exc).__name__,run))
        raise
    with db: db.execute('UPDATE collection_runs SET status=?,input_sha256=?,inserted=?,duplicates=?,detail=? WHERE id=?',(status,h,n,d,detail,run))
    return {'run':run,'inserted':n,'duplicates':d,'status':status}

def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('source',choices=[k for k in KINDS if k!='provider_file']); parser.add_argument('institution'); parser.add_argument('--file'); parser.add_argument('--source-ref'); parser.add_argument('--observed-on'); args=parser.parse_args()
    root=Path(os.environ.get('QMONITOR_INSTANCE',ROOT/'instance')); root.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        with core.managed_connect(root/'research.sqlite3') as db:
            core.init(db); print(json.dumps(collect(db,root,args.source,args.institution,args.file,args.source_ref,args.observed_on),ensure_ascii=False))
    except Exception as exc: parser.exit(1,f'Recolección no completada: {exc}\n')
if __name__=='__main__': main()
