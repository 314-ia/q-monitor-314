"""Private offline documentary intake. No network, no LLM, no automatic approval."""
import argparse
from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
from . import collect, core, deterministic, monitor

ENGINE='DOC-INTAKE-1.0'
MAX_STORAGE=256_000_000
MAX_REPORT=8_000_000
HEX=re.compile(r'[a-f0-9]{64}\Z')
CLAIMS=('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION')
SOURCES=('OFFICIAL_DOCUMENT','VOLUNTARY_SUBMISSION','PUBLIC_RECORD')


def bounded(path, maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('Archivo regular requerido')
        raw=f.read(maximum+1)
    if not raw or len(raw)>maximum: raise ValueError('Archivo vacío o supera límite')
    return raw


def encode(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()


def private_dir(p, create=False):
    if create: p.mkdir(mode=0o700,exist_ok=True)
    if p.is_symlink() or not p.is_dir() or p.stat().st_mode&0o077: raise ValueError('Directorio privado 0700 requerido')
    return p


@contextmanager
def lock(root):
    store=private_dir(Path(root)/'document-acquisition',True)
    fd=os.open(store/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield store


def context(root,k,ref,obs):
    dbpath=Path(root)/'research.sqlite3'
    if not dbpath.is_file(): raise ValueError('Importar primero el catálogo en RESEARCH')
    with closing(sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        monitor.check_research(db)
        inst=collect.get_inst(db,k)
    policy=collect.load_policy(root)
    p=collect.permit(policy,'document_file',inst['country'])
    collect.check_ref(ref,p);collect.observed(obs)
    return {x:inst[x] for x in ('id','domain','country','name')},core.digest(policy)


def fingerprint(inst,policy,ref,obs,sha):
    return core.digest([ENGINE,deterministic.RULESET,inst,policy,ref,obs,sha])


def load(store,ident):
    if not isinstance(ident,str) or not HEX.fullmatch(ident): raise ValueError('ID SHA-256 inválido')
    folder=private_dir(store/ident)
    raw=bounded(folder/'original.txt',collect.MAX_FILE)
    report=deterministic.strict_json(bounded(folder/'report.json',MAX_REPORT))
    digest=report.pop('report_sha256')
    if digest!=core.digest(report) or report['id']!=ident or report['artifact_sha256']!=collect.hash_bytes(raw): raise ValueError('Integridad documental inválida')
    if report['engine']!=ENGINE or report['ruleset']!=deterministic.RULESET or fingerprint(report['institution'],report['policy_sha256'],report['source_ref'],report['observed_on'],report['artifact_sha256'])!=ident or report['analysis']!=deterministic.mentions(raw): raise ValueError('Informe no reproducible')
    report['report_sha256']=digest
    return report,raw


def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())


# Original policy snapshots are private, content-addressed local records, not signatures.
# Only the countries and hosts lists may differ for a previously authorized tuple.
MAX_POLICY=1_000_000


def policy_snapshot(store, policy):
    ph=core.digest(policy)
    encoded=encode(policy)
    if len(encoded)>MAX_POLICY: raise ValueError('Política demasiado grande')
    folder=private_dir(store/'policies',True)
    path=folder/(ph+'.json')
    if path.exists() or path.is_symlink():
        if deterministic.strict_json(bounded(path,MAX_POLICY))!=policy:
            raise ValueError('Snapshot de política alterado')
    else:
        write_new(path,encoded)
    return ph


def snapshot_current(root, ident, confirm=False):
    """Explicitly preserve the original policy for a legacy archived document."""
    if confirm is not True: raise ValueError('Confirmación explícita requerida')
    with lock(root) as store:
        report,_=load(store,ident)
        inst=report['institution']
        policy=collect.load_policy(root)
        if core.digest(policy)!=report['policy_sha256']:
            raise ValueError('La política actual no coincide con la original del documento')
        p=collect.permit(policy,'document_file',inst['country'])
        collect.check_ref(report['source_ref'],p)
        ph=policy_snapshot(store,policy)
    return {'document_id':ident,'policy_sha256':ph,'status':'ORIGINAL_POLICY_PRESERVED','network_calls':0,'llm_calls':0}


def policy_allows_existing(store, report, current):
    """Fail closed unless the archived policy authorized this exact country/host
    and all applicable terms except membership lists remain unchanged."""
    inst=report['institution']; country=inst['country']; ref=report['source_ref']
    new=collect.permit(current,'document_file',country); collect.check_ref(ref,new)
    ph=report['policy_sha256']
    if core.digest(current)==ph: return new
    if not isinstance(ph,str) or not HEX.fullmatch(ph): raise ValueError('Hash de política inválido')
    folder=private_dir(store/'policies')
    original=deterministic.strict_json(bounded(folder/(ph+'.json'),MAX_POLICY))
    if core.digest(original)!=ph: raise ValueError('Snapshot de política alterado')
    if {k:v for k,v in original.items() if k!='sources'}!={k:v for k,v in current.items() if k!='sources'}:
        raise ValueError('Esquema de política modificado')
    old=collect.permit(original,'document_file',country); collect.check_ref(ref,old)
    ignore={'countries','allowed_source_hosts'}
    if {k:v for k,v in old.items() if k not in ignore}!={k:v for k,v in new.items() if k not in ignore}:
        raise ValueError('Términos de autorización modificados')
    return new


def ingest(root,k,ref,obs,file):
    inst,ph=context(root,k,ref,obs)
    raw=bounded(file,collect.MAX_FILE); analysis=deterministic.mentions(raw)
    sha=collect.hash_bytes(raw);ident=fingerprint(inst,ph,ref,obs,sha)
    with lock(root) as store:
        if (inst,ph)!=context(root,k,ref,obs): raise ValueError('Identidad o política modificada')
        policy=collect.load_policy(root)
        if core.digest(policy)!=ph: raise ValueError('Política modificada')
        policy_snapshot(store,policy)
        dest=store/ident
        if dest.exists() or dest.is_symlink():
            report,_=load(store,ident);state='UNCHANGED'
        else:
            report={'schema':1,'engine':ENGINE,'ruleset':deterministic.RULESET,'id':ident,'institution':inst,'policy_sha256':ph,'source_ref':ref,'observed_on':obs,'archived_at':core.utc(),'artifact_sha256':sha,'analysis':analysis,'provenance':'OPERATOR_SUPPLIED_LOCAL_TEXT','status':'PRIVATE_DRAFT_NOT_APPROVED'}
            report['report_sha256']=core.digest(report);encoded=encode(report)
            if len(encoded)>MAX_REPORT: raise ValueError('Informe demasiado grande')
            used=sum(p.stat().st_size for p in store.glob('*/*') if p.is_file())
            if used+len(raw)+len(encoded)>MAX_STORAGE: raise ValueError('Almacén lleno')
            with tempfile.TemporaryDirectory(dir=store,prefix='.staging-') as tmp:
                folder=Path(tmp)/'bundle';folder.mkdir(mode=0o700)
                write_new(folder/'original.txt',raw);write_new(folder/'report.json',encoded);folder.rename(dest)
            state='ARCHIVED_PRIVATE_DRAFT'
    return {'id':ident,'status':state,'mentions':len(report['analysis']['hits']),'artifact_sha256':sha,'llm_calls':0,'network_calls':0}


def show(root,ident):
    store=private_dir(Path(root)/'document-acquisition')
    return load(store,ident)[0]


def prepare(root,ident,start,end,algorithm,function,claim,source_type,service,scope,reviewer,reason,out,confirm=False):
    if confirm is not True: raise ValueError('Revisión humana explícita requerida')
    if claim not in CLAIMS or source_type not in SOURCES or function not in core.FUNCTIONS or algorithm not in core.ALGORITHMS or algorithm=='NONE': raise ValueError('Clasificación documental inválida')
    if (algorithm=='PQC_UNSPECIFIED') != (function=='UNSPECIFIED'): raise ValueError('PQC no especificada requiere función no especificada')
    if claim=='RESEARCH_PARTICIPATION' and algorithm!='PQC_UNSPECIFIED': raise ValueError('Participación en investigación no acredita uso de algoritmo')
    kind=core.ALGORITHMS[algorithm]
    if (kind in ('HYBRID','PQC_KEM') and function!='KEY_ESTABLISHMENT') or (kind=='PQC_SIG' and function not in ('AUTHENTICATION','CERTIFICATE','SIGNATURE')): raise ValueError('Función incompatible')
    for value,limit in [(service,200),(scope,360),(reviewer,200),(reason,1000)]:
        if not isinstance(value,str) or not value.strip() or len(value)>limit: raise ValueError('Campos de revisión obligatorios y acotados')
    with lock(root) as store:
        report,raw=load(store,ident); inst=report['institution']
        if (inst,report['policy_sha256'])!=context(root,inst['id'],report['source_ref'],report['observed_on']): raise ValueError('Identidad o política cambió; archivar nuevamente')
        text=raw.decode('utf-8-sig')
        if type(start) is not int or type(end) is not int or not 0<=start<end<=len(text) or end-start>2000: raise ValueError('Intervalo de extracto inválido')
        excerpt=text[start:end]
        if not excerpt.strip() or excerpt!=excerpt.strip(): raise ValueError('Extracto literal sin espacios exteriores requerido')
        item={'institution_id':inst['id'],'domain':inst['domain'],'source_ref':report['source_ref'],'observed_on':report['observed_on'],'algorithm':algorithm,'function':function,'claim':claim,'source_type':source_type,'service':service,'scope':scope+' | DOC-ID '+ident,'excerpt':excerpt}
        artifact=encode({'schema':1,'claims':[item]})
        policy=collect.load_policy(root);p=collect.permit(policy,'document_file',inst['country'])
        if core.digest(policy)!=report['policy_sha256']: raise ValueError('Política modificada')
        collect.document_rows(inst,p,artifact)
        receipt={'schema':1,'document_id':ident,'artifact_sha256':collect.hash_bytes(artifact),'start':start,'end':end,'reviewer':reviewer,'reason':reason,'reviewed_at':core.utc(),'status':'PREPARED_FOR_PENDING_REVIEW','publication_eligible':False}
        # Output pair in a fresh private directory, atomic rename; no database or public writes.
        out=Path(out)
        if out.exists() or out.is_symlink(): raise ValueError('Directorio de salida ya existe')
        with tempfile.TemporaryDirectory(dir=out.parent,prefix='.document-') as tmp:
            folder=Path(tmp)/'review';folder.mkdir(mode=0o700)
            write_new(folder/'claims.json',artifact);write_new(folder/'review.json',encode(receipt));folder.rename(out)
    return {'document_id':ident,'claims_sha256':receipt['artifact_sha256'],'status':receipt['status'],'llm_calls':0,'network_calls':0}


def status(root):
    root=Path(root);store=root/'document-acquisition';counts={'archived':0,'integrity_failed':0,'with_mentions':0,'without_mentions':0}
    if store.exists() or store.is_symlink():
        private_dir(store)
        for p in sorted(store.iterdir()):
            if not HEX.fullmatch(p.name): continue
            try:
                r,_=load(store,p.name);counts['archived']+=1;counts['with_mentions' if r['analysis']['hits'] else 'without_mentions']+=1
            except (ValueError,OSError,KeyError,TypeError,AttributeError,RecursionError): counts['integrity_failed']+=1
    return {'engine':ENGINE,**counts,'research_db_present':(root/'research.sqlite3').is_file(),'network_calls':0,'llm_calls':0,'publication_enabled':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='cmd',required=True);s.add_parser('status')
    a=s.add_parser('ingest');a.add_argument('institution');a.add_argument('--source-ref',required=True);a.add_argument('--observed-on',required=True);a.add_argument('--file',required=True)
    a=s.add_parser('show');a.add_argument('id')
    a=s.add_parser('preserve-policy');a.add_argument('id');a.add_argument('--confirm-original',action='store_true')
    a=s.add_parser('prepare');a.add_argument('id');a.add_argument('--start',type=int,required=True);a.add_argument('--end',type=int,required=True)
    for k in ('algorithm','function','claim','source-type','service','scope','reviewer','reason','out'): a.add_argument('--'+k,required=True)
    a.add_argument('--confirm-reviewed',action='store_true');v=p.parse_args();root=Path(os.environ.get('QMONITOR_INSTANCE',collect.ROOT/'instance'))
    try:
        if v.cmd=='status': result=status(root)
        elif v.cmd=='ingest': result=ingest(root,v.institution,v.source_ref,v.observed_on,v.file)
        elif v.cmd=='show': result=show(root,v.id)
        elif v.cmd=='preserve-policy': result=snapshot_current(root,v.id,v.confirm_original)
        else: result=prepare(root,v.id,v.start,v.end,v.algorithm,v.function,v.claim,v.source_type,v.service,v.scope,v.reviewer,v.reason,v.out,v.confirm_reviewed)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (ValueError,TypeError,KeyError,AttributeError,OSError,sqlite3.Error,RecursionError) as e: p.exit(1,'Operación rechazada: '+str(e)+'\n')
if __name__=='__main__': main()
