"""Local, private, explicitly initiated ML-DSA-65 attestations. No network."""
import argparse, base64, hashlib, json, os, re, stat, subprocess, tempfile
from contextlib import contextmanager
from pathlib import Path
import fcntl
from . import core

ALGORITHM = 'ML-DSA-65'
SCHEMA = 'Q-MONITOR-314/attestation/1'
CANON = 'QM-JSON-1'  # exact UTF-8 encoding; not RFC 8785
OPENSSL = '/usr/bin/openssl'
MAX_ARTIFACT = 32_000_000
MAX_BUNDLE = 44_000_000
HEX = re.compile(r'[0-9a-f]{64}\Z')
# RFC 9881 SPKI: id-ml-dsa-65, absent parameters, 1952-byte public key.
SPKI_PREFIX = bytes.fromhex('308207b2300b0609608648016503040312038207a100')

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')

def sha(data): return hashlib.sha256(data).hexdigest()

def parse(data):
    def pairs(items):
        d = {}
        for k,v in items:
            if k in d: raise ValueError('JSON con claves duplicadas')
            d[k]=v
        return d
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda v: (_ for _ in ()).throw(ValueError('JSON no finito')))

def run(*args, data=None):
    p = subprocess.run([OPENSSL, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=30, check=False, env={'PATH':'/usr/bin:/bin','OPENSSL_CONF':'/dev/null','LC_ALL':'C'})
    if p.returncode: raise ValueError('OpenSSL: operación criptográfica rechazada (verificar soporte ML-DSA-65)')
    return p.stdout

def key_id(public):
    der = run('pkey','-pubin','-outform','DER',data=public)
    if len(der)!=len(SPKI_PREFIX)+1952 or not der.startswith(SPKI_PREFIX):
        raise ValueError('La clave no es ML-DSA-65 (SPKI requerido)')
    return sha(der)

def read_limited(path, limit):
    with Path(path).open('rb') as f:
        raw=f.read(limit+1)
    if len(raw)>limit: raise ValueError('Archivo demasiado grande')
    return raw

def private_dir(path, create=True):
    path=Path(path)
    if create: path.mkdir(mode=0o700,exist_ok=True)
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode & 0o077:
        raise ValueError('Directorio de atestación debe pertenecer al usuario y tener permisos 0700')
    return path

def private_read(path, limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode & 0o077:
            raise ValueError('Archivo privado inválido: permisos/propietario')
        raw=f.read(limit+1)
    if len(raw)>limit: raise ValueError('Archivo demasiado grande')
    return raw

def write_atomic(path,data,replace=False):
    path=Path(path)
    fd,tmp=tempfile.mkstemp(prefix='.tmp-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        if replace: os.replace(tmp,path)
        else: os.link(tmp,path)  # never replace an existing artifact
        dfd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

@contextmanager
def locked(root):
    root=private_dir(root)
    fd=os.open(root/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield root
    finally: os.close(fd)

def state(root):
    root=private_dir(root,False)
    try: s=parse(private_read(root/'keyring.json',1_000_000))
    except FileNotFoundError: return {'active':None,'keys':{}}
    if not isinstance(s,dict) or set(s)!={'active','keys'} or not isinstance(s['keys'],dict): raise ValueError('Keyring inválido')
    for k,v in s['keys'].items():
        if not HEX.fullmatch(k) or v['status'] not in ('ACTIVE','RETIRED','REVOKED'): raise ValueError('Keyring inválido')
    active=[k for k,v in s['keys'].items() if v['status']=='ACTIVE']
    if active!=([s['active']] if s['active'] else []): raise ValueError('Keyring inconsistente')
    return s

def generate(root,rotate=False):
    with locked(root) as root:
        s=state(root)
        if s['active'] and not rotate: raise ValueError('Ya existe clave activa; utilizar rotate')
        keys=private_dir(root/'keys')
        private=run('genpkey','-algorithm',ALGORITHM)
        public=run('pkey','-pubout',data=private)
        k=key_id(public)
        # Real sign/verify before making key active.
        sample=b'Q-MONITOR-314 key self-test v1'
        sig=sign_bytes(private,sample)
        verify_bytes(public,sample,sig)
        dest=keys/k; dest.mkdir(mode=0o700)
        write_atomic(dest/'private.pem',private)
        write_atomic(dest/'public.pem',public)
        if s['active']: s['keys'][s['active']].update(status='RETIRED',changed_at=core.utc())
        s['keys'][k]={'status':'ACTIVE','created_at':core.utc()};s['active']=k
        write_atomic(root/'keyring.json',canonical(s),replace=True)
        return k

def revoke(root,k,reason):
    if not HEX.fullmatch(k) or not reason.strip() or len(reason)>1000: raise ValueError('ID y motivo obligatorios')
    with locked(root) as root:
        s=state(root)
        if k not in s['keys'] or s['keys'][k]['status']=='REVOKED': raise ValueError('Clave inexistente o ya revocada')
        s['keys'][k].update(status='REVOKED',changed_at=core.utc(),reason=reason)
        if s['active']==k: s['active']=None
        write_atomic(root/'keyring.json',canonical(s),replace=True)

def sign_bytes(private,message):
    with tempfile.TemporaryDirectory(prefix='qm-sign-') as t:
        t=Path(t);write_atomic(t/'key',private);write_atomic(t/'msg',message)
        sig=run('pkeyutl','-sign','-rawin','-inkey',str(t/'key'),'-in',str(t/'msg'))
    if len(sig)!=3309: raise ValueError('Longitud de firma ML-DSA-65 incorrecta')
    return sig

def verify_bytes(public,message,sig):
    if len(sig)!=3309: raise ValueError('Longitud de firma inválida')
    with tempfile.TemporaryDirectory(prefix='qm-verify-') as t:
        t=Path(t)
        for name,b in [('pub',public),('msg',message),('sig',sig)]:write_atomic(t/name,b)
        run('pkeyutl','-verify','-rawin','-pubin','-inkey',str(t/'pub'),'-in',str(t/'msg'),'-sigfile',str(t/'sig'))

def b64(b):return base64.b64encode(b).decode('ascii')
def unb64(s):return base64.b64decode(s,validate=True)

def make_bundle(private,public,kind,obj):
    if kind not in ('LONGITUDINAL_SNAPSHOT','EVIDENCE_RECORD','NATIVE_FIELD_OBSERVATION','CAMPAIGN_OBSERVATION_IMPORT'):raise ValueError('Tipo inválido')
    artifact=canonical(obj)
    if len(artifact)>MAX_ARTIFACT:raise ValueError('Artefacto excede límite')
    m={'schema':SCHEMA,'canonicalization':CANON,'algorithm':ALGORITHM,'key_id':key_id(public),
       'kind':kind,'visibility':'PRIVATE_NOT_PUBLICATION_APPROVED','created_at':core.utc(),
       'artifact_sha256':sha(artifact),'artifact_bytes':len(artifact)}
    sig=sign_bytes(private,canonical(m));verify_bytes(public,canonical(m),sig)
    return canonical({'manifest':m,'artifact_b64':b64(artifact),'signature_b64':b64(sig)})

def verify_bundle(raw,public):
    if len(raw)>MAX_BUNDLE:raise ValueError('Paquete excede límite')
    e=parse(raw)
    if not isinstance(e,dict) or set(e)!={'manifest','artifact_b64','signature_b64'}:raise ValueError('Formato inválido')
    m=e['manifest']
    if not isinstance(m,dict) or set(m)!={'schema','canonicalization','algorithm','key_id','kind','visibility','created_at','artifact_sha256','artifact_bytes'}:raise ValueError('Manifiesto inválido')
    if m['schema']!=SCHEMA or m['canonicalization']!=CANON or m['algorithm']!=ALGORITHM or m['visibility']!='PRIVATE_NOT_PUBLICATION_APPROVED' or m['kind'] not in ('LONGITUDINAL_SNAPSHOT','EVIDENCE_RECORD','NATIVE_FIELD_OBSERVATION','CAMPAIGN_OBSERVATION_IMPORT'):raise ValueError('Perfil de atestación inválido')
    if m['key_id']!=key_id(public):raise ValueError('Clave de confianza no coincide')
    a=unb64(e['artifact_b64'])
    if len(a)>MAX_ARTIFACT or type(m['artifact_bytes']) is not int or len(a)!=m['artifact_bytes'] or sha(a)!=m['artifact_sha256']:raise ValueError('Artefacto alterado')
    if canonical(parse(a))!=a:raise ValueError('Artefacto no canónico')
    verify_bytes(public,canonical(m),unb64(e['signature_b64']))
    return m

def artifact_from_db(db,kind,id_):
    from . import monitor
    monitor.check_research(db)
    if kind=='LONGITUDINAL_SNAPSHOT':
        r=db.execute('SELECT * FROM monitor_snapshots WHERE id=?',(id_,)).fetchone()
        if not r:raise ValueError('Snapshot inexistente')
        o=parse(r['payload'])
        if core.digest(o)!=r['digest'] or core.digest(o['cohort'])!=r['cohort_digest'] or any(o[k]!=r[k] for k in ('cohort_digest','method','as_of')):raise ValueError('Snapshot alterado')
        return {'record':{k:r[k] for k in ('id','created_at','as_of','method','cohort_digest','digest')},'snapshot':o}
    if kind!='EVIDENCE_RECORD':raise ValueError('Tipo inválido')
    r=db.execute('SELECT * FROM evidence WHERE id=?',(id_,)).fetchone()
    if not r:raise ValueError('Evidencia inexistente')
    review=db.execute('SELECT * FROM reviews WHERE evidence_id=? ORDER BY id DESC LIMIT 1',(id_,)).fetchone()
    if not review or review['decision']!='APPROVED':raise ValueError('Evidencia no aprobada en el momento de firma')
    if core.digest({k:r[k] for k in core.EV_FIELDS})!=r['digest']:raise ValueError('Evidencia alterada')
    return {'evidence':dict(r),'review':dict(review),'limitation':'Registro normalizado y decisión histórica; no certifica artefacto original ni vigencia actual.'}

def attest(root,db,kind,id_):
    with locked(root) as root:
        s=state(root);k=s['active']
        if not k:raise ValueError('Sin clave activa; inicializar por CLI')
        keys=private_dir(root/'keys',False);dest=private_dir(keys/k,False)
        private=private_read(dest/'private.pem',100_000);public=private_read(dest/'public.pem',100_000)
        if key_id(public)!=k:raise ValueError('Keyring no coincide con clave')
        with db:
            db.execute('BEGIN')
            obj=artifact_from_db(db,kind,id_)
        raw=make_bundle(private,public,kind,obj)
        out=private_dir(root/'bundles')/(sha(raw)+'.json')
        write_atomic(out,raw)
        return out

def overview(root):
    # No reading private keys or signing in Flask. Counts only; no automatic verification claims.
    root=Path(root)
    if not root.exists():return {'active':None,'keys':{},'bundles':0}
    s=state(root); folder=root/'bundles'
    s['bundles']=sum(1 for p in private_dir(folder,False).glob('*.json') if HEX.fullmatch(p.stem) and p.is_file() and not p.is_symlink()) if folder.exists() else 0
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('init-key','rotate','status'):sub.add_parser(cmd)
    a=sub.add_parser('revoke');a.add_argument('key_id');a.add_argument('--reason',required=True)
    for cmd in ('sign-snapshot','sign-evidence'):
        a=sub.add_parser(cmd);a.add_argument('id',type=int)
    a=sub.add_parser('verify');a.add_argument('bundle');a.add_argument('--public-key',required=True);a.add_argument('--expect-key-id',required=True)
    a=sub.add_parser('public-key');a.add_argument('key_id')
    v=p.parse_args()
    try:
        if v.cmd=='verify':
            public=read_limited(v.public_key,100_000)
            if not HEX.fullmatch(v.expect_key_id) or key_id(public)!=v.expect_key_id:raise ValueError('Huella de confianza no coincide')
            m=verify_bundle(read_limited(v.bundle,MAX_BUNDLE),public)
            print(json.dumps({'signature':'VALID','manifest':m,'trust':'Clave fijada por operador; revocación no comprobada; fecha no certificada; no aprobación de publicación'},ensure_ascii=False,indent=2));return
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Operación disponible solo en investigación')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        instance.mkdir(mode=0o700,parents=True,exist_ok=True)
        root=instance/'attestation'
        if v.cmd=='status':print(json.dumps(overview(root),ensure_ascii=False,indent=2));return
        if v.cmd in ('init-key','rotate'):print('Key ID SHA-256 SPKI:',generate(root,v.cmd=='rotate'));return
        if v.cmd=='revoke':revoke(root,v.key_id,v.reason);print('Revocación local registrada');return
        if v.cmd=='public-key':
            if not HEX.fullmatch(v.key_id) or v.key_id not in state(root)['keys']:raise ValueError('Clave desconocida')
            pub=private_read(private_dir(private_dir(root/'keys',False)/v.key_id,False)/'public.pem',100_000)
            if key_id(pub)!=v.key_id:raise ValueError('Clave alterada')
            print(pub.decode('ascii'),end='');return
        path=instance/'research.sqlite3'
        if not path.is_file():raise ValueError('Iniciar investigación e importar datos primero')
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            out=attest(root,db,'LONGITUDINAL_SNAPSHOT' if v.cmd=='sign-snapshot' else 'EVIDENCE_RECORD',v.id)
        print('Paquete PRIVADO:',out)
    except (Exception) as e:p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
