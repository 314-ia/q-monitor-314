"""Local release hardening. No network, installation, or live restore from this CLI."""
import argparse, hashlib, importlib.metadata, json, os, shutil, stat, tempfile
from pathlib import Path
from . import publication as p, public_evidence as pe, open_data as od, science_release as sr

ROOT=Path(__file__).resolve().parents[1]
FILES={'catalogue.json':p.MAX_BYTES,'native-evidence.json':pe.MAX_BYTES,'open-data.json':od.MAX_BYTES,'science-release.json':sr.LIMIT}
EDITABLE=('document_claims.json','evidence.csv','institutions.csv','provider_assertions.json','tls_observations.json')

def regular(path):
    s=path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise ValueError('Archivo no regular o enlace: '+str(path))
    return s

def directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode): raise ValueError('Directorio no regular: '+str(path))

def private_dir(path):
    path.mkdir(mode=0o700)
    return path

def write(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f: f.write(data)

def stage_public(source,dest,pin,evidence_pin):
    source=Path(source);dest=Path(dest)
    pe.check_pin(pin);pe.check_pin(evidence_pin)
    directory(source);directory(source/'public');directory(dest.parent)
    if dest.exists() or dest.is_symlink(): raise ValueError('Destino ya existe; preparar uno nuevo')
    if dest.resolve().is_relative_to(source.resolve()): raise ValueError('Destino debe quedar fuera de instancia privada')
    raw={}
    for name,limit in FILES.items():
        file=source/'public'/name
        if file.exists() or file.is_symlink():
            regular(file);raw[name]=od.read(file,limit)
    if 'catalogue.json' not in raw: raise ValueError('Catálogo público requerido')
    # Validate the exact bytes that will be served; use private temp file for legacy parser.
    with tempfile.TemporaryDirectory() as t:
        file=Path(t)/'catalogue.json';write(file,raw['catalogue.json']);cat=p.load(file)
    base=od.verify(raw['open-data.json'],pin) if 'open-data.json' in raw else None
    if base and base['dataset']['catalogue']['digest']!=cat['digest']: raise ValueError('Catálogo y dataset no coinciden')
    if 'native-evidence.json' in raw: pe.verify(raw['native-evidence.json'],evidence_pin)
    if 'science-release.json' in raw:
        science=sr.verify(raw['science-release.json'],pin)
        if not base or not sr.matches(science,base): raise ValueError('Publicación científica no coincide')
    private_dir(dest)
    try:
        private_dir(dest/'public')
        for name,data in raw.items(): write(dest/'public'/name,data)
    except BaseException:
        shutil.rmtree(dest);raise
    return {'files':sorted(raw),'sha256':{name:hashlib.sha256(data).hexdigest() for name,data in raw.items()},'automatic_refresh':False}

def check_public(root):
    root=Path(root);directory(root);directory(root/'public')
    if {x.name for x in root.iterdir()}!={'public'}: raise ValueError('Instancia pública debe contener exclusivamente public/')
    names={x.name for x in (root/'public').iterdir()}
    if not names<=FILES.keys() or 'catalogue.json' not in names: raise ValueError('Archivos públicos inesperados')
    for name in names: regular(root/'public'/name)

def inventory(root):
    root=Path(root);directory(root);out={}
    for path in sorted(root.rglob('*')):
        if path.is_symlink(): raise ValueError('Enlaces no permitidos: '+str(path))
        if path.is_dir(): directory(path);continue
        regular(path)
        with path.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        out[path.relative_to(root).as_posix()]=digest
    return out

def copy_tree(src,dst):
    directory(src);private_dir(dst)
    for item in sorted(src.iterdir()):
        if item.is_symlink(): raise ValueError('Enlaces no permitidos: '+str(item))
        if item.is_dir(): copy_tree(item,dst/item.name)
        else: copy_file(item,dst/item.name)

def copy_file(src,dst):
    regular(src)
    with src.open('rb') as fi,os.fdopen(os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as fo: shutil.copyfileobj(fi,fo)

def backup(root,dest,confirmed=False):
    if not confirmed: raise ValueError('Detener servidores, timers y demás escritores antes de confirmar')
    root=Path(root).resolve();dest=Path(dest).absolute();directory(dest.parent)
    if dest.resolve().is_relative_to(root/'instance') or dest.resolve().is_relative_to(root/'config') or dest.resolve().is_relative_to(root/'examples'): raise ValueError('Destino dentro del origen')
    private_dir(dest)
    try:
        data=private_dir(dest/'data')
        for name in ('instance','config'):
            if (root/name).exists(): copy_tree(root/name,data/name)
        private_dir(data/'examples')
        for name in EDITABLE:
            src=root/'examples'/name
            if src.exists() or src.is_symlink(): copy_file(src,data/'examples'/name)
        copy_file(root/'VERSION',data/'VERSION')
        manifest=inventory(data)
        write(dest/'manifest.json',json.dumps(manifest,sort_keys=True,indent=2).encode())
        verify_backup(dest)
    except BaseException:
        shutil.rmtree(dest);raise
    return {'files':len(manifest),'contains_private_keys':True,'encrypted':False,'scope':'OFFLINE_STATE_COPY'}

def verify_backup(path):
    path=Path(path);directory(path);regular(path/'manifest.json')
    expected=json.loads((path/'manifest.json').read_text())
    if type(expected)!=dict or expected!=inventory(path/'data'): raise ValueError('Manifest no coincide')
    return {'integrity':'SHA256_VALID','files':len(expected),'authenticated':False}

def restore_staging(source,dest):
    source=Path(source);dest=Path(dest);directory(dest.parent)
    if dest.resolve().is_relative_to(source.resolve()): raise ValueError('Destino dentro del backup')
    verify_backup(source);copy_tree(source/'data',dest)
    if inventory(dest)!=inventory(source/'data'): raise ValueError('Restauración no coincide')
    return {'state':'STAGED_ONLY','files':len(inventory(dest))}

def preflight(root):
    root=Path(root);issues=[]
    for name in ('instance','instance/session.key','instance/admin.hash','instance/attestation'):
        path=root/name
        if not path.exists() and not path.is_symlink(): continue
        s=path.lstat()
        if stat.S_ISLNK(s.st_mode) or s.st_mode & 0o077: issues.append(name)
    versions={d.metadata['Name']:d.version for d in importlib.metadata.distributions() if d.metadata['Name']}
    return {'version':(root/'VERSION').read_text().strip(),'permission_review':issues,'dependencies':versions,'gunicorn_available':any(k.lower()=='gunicorn' for k in versions),'production_approved':False}

def main():
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='cmd',required=True)
    sub.add_parser('preflight')
    stage=sub.add_parser('stage-public');stage.add_argument('dest');stage.add_argument('--expect-key-id',required=True);stage.add_argument('--expect-evidence-key-id',required=True)
    b=sub.add_parser('backup');b.add_argument('dest');b.add_argument('--confirm-stopped',action='store_true')
    v=sub.add_parser('verify-backup');v.add_argument('source')
    r=sub.add_parser('restore-staging');r.add_argument('source');r.add_argument('dest')
    a=parser.parse_args()
    try:
        if a.cmd=='preflight': result=preflight(ROOT)
        elif a.cmd=='stage-public': result=stage_public(ROOT/'instance',a.dest,a.expect_key_id,a.expect_evidence_key_id)
        elif a.cmd=='backup':result=backup(ROOT,a.dest,a.confirm_stopped)
        elif a.cmd=='verify-backup':result=verify_backup(a.source)
        else:result=restore_staging(a.source,a.dest)
    except (ValueError,OSError,KeyError,TypeError,RuntimeError) as e: parser.exit(1,f'Error: {e}\n')
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=='__main__':main()
